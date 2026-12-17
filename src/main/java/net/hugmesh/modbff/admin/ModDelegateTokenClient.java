package net.hugmesh.modbff.admin;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/**
 * Mints and caches mod-bff's OWN Casdoor client-credentials token for the moderation-delegate
 * surface (hugmesh-admin-bff-api#110, operator answer B). The application it mints for holds
 * only {@code ROLE_MOD_DELEGATE}, which admin-bff admits on
 * {@code /bff/internal/moderation-delegate/**} and nowhere else.
 *
 * <p>A copy of auth-core's {@code CasdoorServiceTokenClient} (mod-bff does not depend on
 * auth-core): {@code POST /api/login/oauth/access_token} with {@code grant_type=client_credentials},
 * re-minted 60 s before {@code expires_in} (30 min when Casdoor omits it). A failed mint is an
 * error on the returned {@link Mono}, never a token-less request. The token is never logged.
 */
public class ModDelegateTokenClient implements Supplier<Mono<String>> {

    static final String TOKEN_PATH = "/api/login/oauth/access_token";
    static final Duration EXPIRY_SKEW = Duration.ofSeconds(60);
    static final Duration DEFAULT_TTL = Duration.ofMinutes(30);

    private static final Logger log = LoggerFactory.getLogger(ModDelegateTokenClient.class);
    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() { };

    private final WebClient casdoor;
    private final String clientId;
    private final String clientSecret;
    private final Clock clock;
    private final AtomicReference<Cached> cache = new AtomicReference<>();

    public ModDelegateTokenClient(WebClient casdoor, String clientId, String clientSecret) {
        this(casdoor, clientId, clientSecret, Clock.systemUTC());
    }

    /** Test seam: the clock that decides staleness. */
    ModDelegateTokenClient(WebClient casdoor, String clientId, String clientSecret, Clock clock) {
        this.casdoor = casdoor;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.clock = clock;
    }

    @Override
    public Mono<String> get() {
        return Mono.defer(() -> {
            Cached c = cache.get();
            return c != null && clock.instant().isBefore(c.staleAt()) ? Mono.just(c.token()) : mint();
        });
    }

    private Mono<String> mint() {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        form.add("client_id", clientId);
        form.add("client_secret", clientSecret);
        return casdoor.post()
                .uri(TOKEN_PATH)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData(form))
                .retrieve()
                .bodyToMono(MAP_TYPE)
                .switchIfEmpty(Mono.error(() -> new IllegalStateException("casdoor token mint returned an empty body")))
                .flatMap(this::cacheAndReturn);
    }

    private Mono<String> cacheAndReturn(Map<String, Object> json) {
        Object at = json.get("access_token");
        if (!(at instanceof String token) || token.isBlank()) {
            return Mono.error(new IllegalStateException("casdoor token mint returned no access_token"));
        }
        Object exp = json.get("expires_in");
        long expiresIn = exp instanceof Number num ? num.longValue() : 0L;
        Duration ttl = expiresIn > 0 ? Duration.ofSeconds(expiresIn) : DEFAULT_TTL;
        Instant staleAt = clock.instant().plus(ttl).minus(EXPIRY_SKEW);
        cache.set(new Cached(token, staleAt));
        log.debug("[mod-delegate] minted a token for client '{}' (stale at {})", clientId, staleAt);
        return Mono.just(token);
    }

    private record Cached(String token, Instant staleAt) { }
}
