package net.hugmesh.modbff.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/** mod-bff's own delegate login: minted once, reused while fresh, re-minted when stale. */
class ModDelegateTokenClientTest {

    private final AtomicInteger mints = new AtomicInteger();

    private WebClient casdoor(String body) {
        return WebClient.builder().baseUrl("http://casdoor.test").exchangeFunction(req -> {
            assertThat(req.url().getPath()).isEqualTo(ModDelegateTokenClient.TOKEN_PATH);
            mints.incrementAndGet();
            return Mono.just(ClientResponse.create(HttpStatus.OK)
                    .header("Content-Type", MediaType.APPLICATION_JSON_VALUE).body(body).build());
        }).build();
    }

    static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-12-17T00:00:00Z");
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    @Test
    void aFreshToken_isReused_andAStaleOne_isReminted() {
        MovableClock clock = new MovableClock();
        ModDelegateTokenClient tokens = new ModDelegateTokenClient(
                casdoor("{\"access_token\":\"t1\",\"expires_in\":600}"), "app-mod-delegate", "s", clock);
        StepVerifier.create(tokens.get()).expectNext("t1").verifyComplete();
        StepVerifier.create(tokens.get()).expectNext("t1").verifyComplete();
        assertThat(mints).hasValue(1);
        clock.now = clock.now.plus(Duration.ofSeconds(541));
        StepVerifier.create(tokens.get()).expectNext("t1").verifyComplete();
        assertThat(mints).hasValue(2);
    }

    @Test
    void anAnswerWithoutAToken_isAnError() {
        ModDelegateTokenClient tokens = new ModDelegateTokenClient(casdoor("{\"error\":\"invalid_client\"}"), "a", "s");
        StepVerifier.create(tokens.get()).expectErrorMessage("casdoor token mint returned no access_token").verify();
    }

    @Test
    void theDelegate_buildsBothWriteClientsOnTheDelegatePath() throws Exception {
        AdminApiConfig.ModerationDelegate d = new AdminApiConfig.ModerationDelegate(WebClient.create());
        assertThat(basePath(d.suspensionClient())).isEqualTo(AdminSuspensionClient.DELEGATE_BASE_PATH);
        assertThat(basePath(d.domainLockClient())).isEqualTo(AdminDomainLockClient.DELEGATE_BASE_PATH);
        assertThat(basePath(new AdminSuspensionClient(WebClient.create()))).isEqualTo(AdminSuspensionClient.ADMIN_BASE_PATH);
    }

    private static Object basePath(Object client) throws Exception {
        java.lang.reflect.Field f = client.getClass().getDeclaredField("basePath");
        f.setAccessible(true);
        return f.get(client);
    }

    @Test
    void enablingTheDelegate_withoutASecret_refusesToStart() {
        assertThatThrownBy(() -> new AdminApiConfig.ModerationDelegateConfig()
                .modDelegateTokenClient(WebClient.builder(), "http://casdoor.test", "app-mod-delegate", ""))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("client-secret");
    }
}
