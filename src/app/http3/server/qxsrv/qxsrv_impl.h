#ifndef APP_HTTP3_SERVER_QXSRV_QXSRV_IMPL_H
#define APP_HTTP3_SERVER_QXSRV_QXSRV_IMPL_H

/* Internal to qxsrv. Two-way dependency with srvrun: qxsrv reads
 * srvrun_cfg (srvrun-internal), and srvrun holds the running side in
 * env->qx. */

#include "app/http3/server/qxsrv/qxsrv.h"
#include "common/arch/sysops.h"
#include "common/bytes/util/num.h"
#include "transport/io/socket/poll/wait.h"
#include "transport/io/socket/tcp/tcpl.h"

#endif
