/*
 * Demo sensor driver. It serves the private path /dev/priv/sensor0.
 * secpol lets only qnx_bpfd_t connect to it, so every other client must go
 * through /dev/sensor0 and the eBPF programs of qnx-bpfd.
 *
 *   read    returns one sensor_sample_t (16 bytes)
 *   write   takes one 8-byte qnxbpf_sensor_frame_t or a 4-byte int32_t center value
 *   devctl  SENSOR_DCMD_RESET sets the sequence counter to zero
 */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __QNX__
#include <sys/iofunc.h> /* must come before dispatch.h: it sets the OCB types */
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/resmgr.h>
#include <sys/stat.h>
#endif

#include "bpfd_shm.h"
#include "qnxbpf_abi.h"

#define SENSOR_DCMD_RESET ((uint32_t)__DION(_DCMD_MISC, 0x20))

typedef struct sensor_sample {
    uint32_t sequence;
    int32_t  value_milli;
    uint64_t timestamp_cycles;
} sensor_sample_t;

static uint32_t next_sequence;
static int32_t center_milli = 25000;
static pthread_mutex_t sensor_lock = PTHREAD_MUTEX_INITIALIZER;

/* A triangle wave of +/- 500 around the center, so that changes are visible. */
static sensor_sample_t take_sample(void)
{
    sensor_sample_t sample;
    pthread_mutex_lock(&sensor_lock);
    int32_t phase = (int32_t)(next_sequence % 200U);
    int32_t offset = phase < 100 ? phase * 10 - 500 : 1500 - phase * 10;
    sample.sequence = next_sequence;
    /* Unsigned addition wraps. A signed overflow would be undefined. */
    sample.value_milli = (int32_t)((uint32_t)center_milli + (uint32_t)offset);
    sample.timestamp_cycles = bpfd_cycles();
    next_sequence++;
    pthread_mutex_unlock(&sensor_lock);
    return sample;
}

static void set_center(int32_t value_milli)
{
    pthread_mutex_lock(&sensor_lock);
    center_milli = value_milli;
    pthread_mutex_unlock(&sensor_lock);
}

static int run_sensor_command(uint32_t dcmd)
{
    if (dcmd != SENSOR_DCMD_RESET) {
        return ENOTTY;
    }
    pthread_mutex_lock(&sensor_lock);
    next_sequence = 0;
    pthread_mutex_unlock(&sensor_lock);
    return 0;
}

#ifdef __QNX__

static int sensor_io_read(resmgr_context_t *ctp, io_read_t *msg, iofunc_ocb_t *ocb)
{
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    if (_IO_READ_GET_NBYTES(msg) < sizeof(sensor_sample_t)) {
        return EINVAL;
    }
    sensor_sample_t sample = take_sample();
    MsgReply(ctp->rcvid, (long)sizeof(sample), &sample, sizeof(sample));
    return _RESMGR_NOREPLY;
}

static int sensor_io_write(resmgr_context_t *ctp, io_write_t *msg, iofunc_ocb_t *ocb)
{
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    qnxbpf_sensor_frame_t frame;
    if (_IO_WRITE_GET_NBYTES(msg) != sizeof(frame)) {
        return EINVAL;
    }
    ssize_t copied = resmgr_msgread(ctp, &frame, sizeof(frame), sizeof(msg->i));
    if (copied != (ssize_t)sizeof(frame)) {
        return EBADMSG;
    }
    set_center(frame.value);
    _IO_SET_WRITE_NBYTES(ctp, sizeof(frame));
    return _RESMGR_NPARTS(0);
}

static int sensor_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }
    int error = run_sensor_command((uint32_t)msg->i.dcmd);
    if (error != 0) {
        return error;
    }
    memset(&msg->o, 0, sizeof(msg->o));
    return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
}

static int serve_sensor(void)
{
    static resmgr_connect_funcs_t connect_funcs;
    static resmgr_io_funcs_t io_funcs;
    static iofunc_attr_t attr;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = sensor_io_read;
    io_funcs.write = sensor_io_write;
    io_funcs.devctl = sensor_io_devctl;
    /* A second barrier behind secpol: only the owner can open the device. */
    iofunc_attr_init(&attr, S_IFNAM | 0600, NULL, NULL);

    /* Fixed priority prevents high-priority probe workers from boosting the driver. */
    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    if (chid == -1) {
        return errno;
    }
    dispatch_t *dispatch = dispatch_create_channel(chid, 0);
    if (dispatch == NULL) {
        int saved = errno;
        ChannelDestroy(chid);
        return saved;
    }
    resmgr_attr_t attributes;
    memset(&attributes, 0, sizeof(attributes));
    attributes.nparts_max = 1;
    attributes.msg_max_size = 2048;
    if (resmgr_attach(dispatch, &attributes, QNXBPF_PRIV_SENSOR_PATH, _FTYPE_ANY, 0,
                      &connect_funcs, &io_funcs, &attr) == -1) {
        return errno;
    }
    dispatch_context_t *context = dispatch_context_alloc(dispatch);
    if (context == NULL) {
        return errno;
    }
    for (;;) {
        context = dispatch_block(context);
        if (context == NULL) {
            return errno;
        }
        dispatch_handler(context);
    }
}

#else

static int handle_sim_message(bpfd_sim_msg_t *message)
{
    if (message->op == QNXBPF_OP_READ) {
        if (message->reply_capacity < sizeof(sensor_sample_t)) {
            return EINVAL;
        }
        sensor_sample_t sample = take_sample();
        memcpy(message->data, &sample, sizeof(sample));
        message->reply_len = sizeof(sample);
        return 0;
    }
    if (message->op == QNXBPF_OP_WRITE) {
        qnxbpf_sensor_frame_t frame;
        if (message->data_len != sizeof(frame)) {
            return EINVAL;
        }
        memcpy(&frame, message->data, sizeof(frame));
        set_center(frame.value);
        return 0;
    }
    return run_sensor_command(message->dcmd);
}

static int serve_sensor(void)
{
    return bpfd_sim_serve(QNXBPF_PRIV_SENSOR_PATH, handle_sim_message);
}

#endif

int main(void)
{
    int error = serve_sensor();
    fprintf(stderr, "sensor_backend: cannot serve %s: %s\n", QNXBPF_PRIV_SENSOR_PATH,
            strerror(error));
    return EXIT_FAILURE;
}
