package net.hugmesh.modbff.tube;

import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.modbff.external.BlockOutcome;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@link TubeModClient} over HTTP to hugmesh-tube-bff-api's moderator hold surface,
 * {@code POST /bff/tube/mod/media/{hold,lift}} with {@code {path, reason}}. The caller's
 * bearer is forwarded (see {@link TubeApiConfig}), so tube-bff re-checks the real
 * moderator: MOD and TUBE, own brand only, never their own video.
 *
 * <p>HONESTY: a 2xx means the hold or lift already landed ({@link BlockOutcome#OK}). A 400,
 * 403 or 404 is a real contract answer (malformed path, another brand's or the moderator's
 * own video, nothing to lift) and propagates as that {@link ApiException}, so no ledger row
 * is written. Anything else (breaker open, connect failure, 5xx, timeout) resolves to
 * {@code degraded:<reason>} via the circuit-breaker fallback, never a success.
 */
public class HttpTubeModClient implements TubeModClient {

    private static final Logger log = LoggerFactory.getLogger(HttpTubeModClient.class);

    private final WebClient http;

    public HttpTubeModClient(final WebClient webClient) {
        this.http = webClient;
    }

    @Override
    @CircuitBreaker(name = "tube-bff", fallbackMethod = "actFallback")
    public Mono<BlockOutcome> hide(String path, String reason) {
        return act("hold", path, reason);
    }

    @Override
    @CircuitBreaker(name = "tube-bff", fallbackMethod = "actFallback")
    public Mono<BlockOutcome> lift(String path, String reason) {
        return act("lift", path, reason);
    }

    private Mono<BlockOutcome> act(String verb, String path, String reason) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("path", path);
        if (reason != null) body.put("reason", reason);
        return http.post()
                .uri("/bff/tube/mod/media/" + verb)
                .bodyValue(body)
                .retrieve()
                .onStatus(s -> s.value() == 404, r -> Mono.error(ApiException.notFound(
                        "no hold is in force on that video")))
                .onStatus(s -> s.value() == 403, r -> Mono.error(ApiException.forbidden(
                        "tube-bff refused the hold: another brand's video, or the moderator's own")))
                .onStatus(s -> s.value() == 400, r -> Mono.error(ApiException.badRequest(
                        "tube-bff refused the path: it must be /<domain>/<owner>/...")))
                .toBodilessEntity()
                .doOnSuccess(r -> log.info("[tube-bff] mod {} APPLIED path={}", verb, path))
                .thenReturn(BlockOutcome.OK);
    }

    /**
     * Shared fallback for hold and lift. A REAL 4xx contract answer (mapped in {@link #act})
     * is re-propagated so the moderator sees it; everything else collapses to
     * {@code degraded:<reason>}: the effect did NOT land and the caller must say so.
     */
    @SuppressWarnings("unused")
    private Mono<BlockOutcome> actFallback(String path, String reason, Throwable t) {
        if (t instanceof ApiException) {
            return Mono.error(t);
        }
        log.warn("[tube-bff] mod call degraded path={} — {}", path, t.toString());
        return Mono.just(BlockOutcome.degraded(t.getClass().getSimpleName()));
    }
}
