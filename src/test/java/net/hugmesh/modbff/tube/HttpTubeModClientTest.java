package net.hugmesh.modbff.tube;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.modbff.external.BlockOutcome;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Pins the {@link HttpTubeModClient} HTTP contract against tube-bff's moderator hold
 * surface (hugmesh-tube-bff-api#9) with a recording {@link ExchangeFunction}, the
 * {@code OwncastModClientTest} idiom:
 * <ul>
 *   <li>hide and lift POST {@code {path, reason}} to {@code /bff/tube/mod/media/hold|lift};</li>
 *   <li>a 2xx (201 placed or 200 already held) is {@code ok};</li>
 *   <li>a 400, 403 or 404 propagates as that {@link ApiException}, never a degraded blur;</li>
 *   <li>the circuit-breaker fallback re-throws an {@link ApiException} and degrades
 *       anything else, never a success.</li>
 * </ul>
 */
class HttpTubeModClientTest {

    static final String PATH = "/brandx/carol/videos/v.mp4";

    static class Recorder implements ExchangeFunction {
        final List<ClientRequest> requests = new ArrayList<>();
        final HttpStatus status;

        Recorder(HttpStatus status) {
            this.status = status;
        }

        @Override
        public Mono<ClientResponse> exchange(ClientRequest request) {
            requests.add(request);
            return Mono.just(ClientResponse.create(status).body("").build());
        }
    }

    private static HttpTubeModClient client(Recorder rec) {
        return new HttpTubeModClient(
                WebClient.builder().baseUrl("http://tube-bff.test").exchangeFunction(rec).build());
    }

    private static String bodyOf(ClientRequest req) {
        org.springframework.mock.http.client.reactive.MockClientHttpRequest sink =
                new org.springframework.mock.http.client.reactive.MockClientHttpRequest(
                        req.method(), req.url());
        req.writeTo(sink, org.springframework.web.reactive.function.client.ExchangeStrategies
                .withDefaults()).block();
        return sink.getBodyAsString().block();
    }

    @Test
    void hide_postsThePathAndReasonToHold_201IsOk() {
        Recorder rec = new Recorder(HttpStatus.CREATED);
        StepVerifier.create(client(rec).hide(PATH, "report 42"))
                .assertNext(o -> assertThat(o.isOk()).isTrue()).verifyComplete();
        ClientRequest req = rec.requests.get(0);
        assertThat(req.method()).isEqualTo(HttpMethod.POST);
        assertThat(req.url().getPath()).isEqualTo("/bff/tube/mod/media/hold");
        assertThat(bodyOf(req)).contains("\"path\":\"" + PATH + "\"").contains("\"reason\":\"report 42\"");
    }

    @Test
    void hide_alreadyHeld200_isOk() {
        StepVerifier.create(client(new Recorder(HttpStatus.OK)).hide(PATH, null))
                .assertNext(o -> assertThat(o.isOk()).isTrue()).verifyComplete();
    }

    @Test
    void lift_postsToLift() {
        Recorder rec = new Recorder(HttpStatus.OK);
        StepVerifier.create(client(rec).lift(PATH, null))
                .assertNext(o -> assertThat(o.isOk()).isTrue()).verifyComplete();
        assertThat(rec.requests.get(0).url().getPath()).isEqualTo("/bff/tube/mod/media/lift");
        assertThat(bodyOf(rec.requests.get(0))).doesNotContain("reason");
    }

    @Test
    void contractAnswers_propagateWithTheirStatus_neverASuccess() {
        for (HttpStatus s : new HttpStatus[] {HttpStatus.NOT_FOUND, HttpStatus.FORBIDDEN, HttpStatus.BAD_REQUEST}) {
            StepVerifier.create(client(new Recorder(s)).lift(PATH, null))
                    .expectErrorSatisfies(e -> {
                        assertThat(e).as(s.toString()).isInstanceOf(ApiException.class);
                        assertThat(((ApiException) e).status().value()).isEqualTo(s.value());
                    })
                    .verify();
        }
    }

    @Test
    void a5xx_isAnError_notASuccess() {
        StepVerifier.create(client(new Recorder(HttpStatus.BAD_GATEWAY)).hide(PATH, null))
                .expectErrorSatisfies(e -> assertThat(e).isNotInstanceOf(ApiException.class))
                .verify();
    }

    @Test
    void fallback_reThrowsAContractAnswer_andDegradesTheRest() throws Exception {
        HttpTubeModClient c = client(new Recorder(HttpStatus.OK));
        Method fallback = HttpTubeModClient.class.getDeclaredMethod(
                "actFallback", String.class, String.class, Throwable.class);
        fallback.setAccessible(true);

        @SuppressWarnings("unchecked")
        Mono<BlockOutcome> contract = (Mono<BlockOutcome>) fallback.invoke(c, PATH, null,
                ApiException.notFound("no hold"));
        StepVerifier.create(contract).expectError(ApiException.class).verify();

        @SuppressWarnings("unchecked")
        Mono<BlockOutcome> down = (Mono<BlockOutcome>) fallback.invoke(c, PATH, null,
                new java.net.ConnectException("refused"));
        StepVerifier.create(down)
                .assertNext(o -> {
                    assertThat(o.isOk()).isFalse();
                    assertThat(o.result()).isEqualTo("degraded:ConnectException");
                })
                .verifyComplete();
    }
}
