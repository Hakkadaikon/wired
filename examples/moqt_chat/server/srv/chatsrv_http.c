/* moqt_chat's plain HTTP/3 answer: identical shape to examples/word_list.
 */

#include "moqt_chat/server/srv/chatsrv.h"

int chatsrv_on_request(
    void*                       ctx,
    const wired_h3reqdrive_req* req,
    u64                         offset,
    wired_obuf*                 body_out,
    const char**                content_type,
    int*                        more,
    u64*                        total_size) {
  static const u8 chatsrv_http_body[] =
      "moqt_chat: connect via WebTransport to join the chat room. The "
      "server offers the subprotocols moqt-23 moqt-22 moqt-19 moqt-18 "
      "(draft-ietf-moq-transport-23/22/19/18); with no subprotocol "
      "negotiated the session runs draft-ietf-moq-transport-19. Each "
      "participant PUBLISHes its tracks and SUBSCRIBEs to every other "
      "participant's tracks.\n";
  (void)ctx;
  (void)req;
  (void)offset;
  (void)more;
  (void)total_size;
  *content_type = "text/plain";
  body_out->len = 0;
  wired_obuf_put(
      body_out, wired_span_of(chatsrv_http_body, sizeof chatsrv_http_body - 1));
  return 1;
}
