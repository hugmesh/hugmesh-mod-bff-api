package net.hugmesh.modbff.admin;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * The moderation-delegate call (hugmesh-admin-bff-api#110, answer B): mod-bff's own token in
 * Authorization, the moderator's token in its own header, the internal header when configured,
 * and no call at all when there is no moderator to act for.
 */
class ModerationDelegateFilterTest {

    private final List<ClientRequest> sent = new ArrayList<>();

    @SuppressWarnings("unchecked")
    private final ObjectProvider<net.hugmesh.modbff.federation.SessionExchangeService> none =
            org.mockito.Mockito.mock(ObjectProvider.class);

    private AdminDomainLockClient client(Supplier<Mono<String>> serviceToken, Mono<String> moderator, String internalToken) {
        WebClient web = WebClient.builder().baseUrl("http://admin-bff.test")
                .filter(ModerationDelegateFilter.of(serviceToken, p -> moderator, none, "X-Internal-Token", internalToken))
                .exchangeFunction(req -> {
                    sent.add(req);
                    return Mono.just(ClientResponse.create(HttpStatus.OK).body("").build());
                })
                .build();
        return new AdminDomainLockClient(web, AdminDomainLockClient.DELEGATE_BASE_PATH);
    }

    @Test
    void aDelegateCall_carriesBothTokens_onTheDelegatePath() {
        StepVerifier.create(client(() -> Mono.just("svc-token"), Mono.just("mira-jwt"), "s3cret")
                        .lock(AdminDomainLockClient.ROLE_MATRIX_DOMAINLOCKED, "alice", "spam"))
                .assertNext(o -> assertThat(o.state()).isEqualTo("pending-reconcile"))
                .verifyComplete();
        assertThat(sent).hasSize(1);
        ClientRequest req = sent.get(0);
        assertThat(req.url().getPath())
                .isEqualTo("/bff/internal/moderation-delegate/domain-lock/ROLE_MATRIX_DOMAINLOCKED/alice");
        assertThat(req.headers().getFirst(HttpHeaders.AUTHORIZATION)).isEqualTo("Bearer svc-token");
        assertThat(req.headers().getFirst(ModerationDelegateFilter.ACTING_USER_HEADER)).isEqualTo("mira-jwt");
        assertThat(req.headers().getFirst("X-Internal-Token")).isEqualTo("s3cret");
    }

    @Test
    void noInternalToken_configured_sendsNoInternalHeader() {
        StepVerifier.create(client(() -> Mono.just("svc-token"), Mono.just("mira-jwt"), "")
                        .unlock(AdminDomainLockClient.ROLE_MATRIX_DOMAINLOCKED, "alice"))
                .expectNextCount(1).verifyComplete();
        assertThat(sent.get(0).headers().getFirst("X-Internal-Token")).isNull();
    }

    @Test
    void noModerator_meansNoCall_andADegradedOutcome() {
        // The circuit-breaker aspect is not woven in a plain unit test, so the error surfaces
        // directly; in the app the fallback turns it into degraded, never success.
        StepVerifier.create(client(() -> Mono.just("svc-token"), Mono.empty(), "s3cret")
                        .lock(AdminDomainLockClient.ROLE_MATRIX_DOMAINLOCKED, "alice", null))
                .expectErrorMessage("no moderator token to act for; the moderation write was not sent")
                .verify();
        assertThat(sent).isEmpty();
    }

    @Test
    void aFailedMint_meansNoCall() {
        StepVerifier.create(client(() -> Mono.error(new IllegalStateException("casdoor down")), Mono.just("mira-jwt"), "")
                        .lock(AdminDomainLockClient.ROLE_MATRIX_DOMAINLOCKED, "alice", null))
                .expectErrorMessage("casdoor down")
                .verify();
        assertThat(sent).isEmpty();
    }

    @Test
    void theSuspensionClient_usesTheDelegatePathToo() {
        WebClient web = WebClient.builder().baseUrl("http://admin-bff.test")
                .filter(ModerationDelegateFilter.of(() -> Mono.just("svc-token"), p -> Mono.just("mira-jwt"), none, "", ""))
                .exchangeFunction(req -> {
                    sent.add(req);
                    return Mono.just(ClientResponse.create(HttpStatus.OK).body("").build());
                })
                .build();
        AdminSuspensionClient bans = new AdminSuspensionClient(web, AdminSuspensionClient.DELEGATE_BASE_PATH);
        StepVerifier.create(bans.suspend("ROLE_MATRIX", "alice", 3600L, "spam")).expectNextCount(1).verifyComplete();
        StepVerifier.create(bans.clear("ROLE_MATRIX", "alice")).expectNextCount(1).verifyComplete();
        assertThat(sent).extracting(r -> r.url().getPath()).containsExactly(
                "/bff/internal/moderation-delegate/access-roles/ROLE_MATRIX/alice",
                "/bff/internal/moderation-delegate/access-roles/ROLE_MATRIX/alice");
    }
}
