use core_test_support::test_codex_exec::TestCodexExecBuilder;
use wiremock::Mock;
use wiremock::MockServer;
use wiremock::ResponseTemplate;
use wiremock::matchers::header;
use wiremock::matchers::method;
use wiremock::matchers::path;

const HTTP_UPGRADE_REQUIRED: u16 = 426;
const HTTP_ONLY_FALLBACK_PRIORITY: u8 = u8::MAX;

/// Use the production fallback when an Exec fixture only implements HTTP SSE.
pub(super) async fn command_with_http_server(
    test: &TestCodexExecBuilder,
    server: &MockServer,
) -> assert_cmd::Command {
    // A dedicated test response keeps priority over this unsupported-upgrade fallback.
    Mock::given(method("GET"))
        .and(path("/v1/responses"))
        .and(header("upgrade", "websocket"))
        .respond_with(ResponseTemplate::new(HTTP_UPGRADE_REQUIRED))
        .with_priority(HTTP_ONLY_FALLBACK_PRIORITY)
        .mount(server)
        .await;
    test.cmd_with_server(server)
}
