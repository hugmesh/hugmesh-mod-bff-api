package net.hugmesh.modbff.admin;

import java.util.function.Function;
import java.util.function.Supplier;
import net.hugmesh.modbff.federation.BearerForwardingFilter;
import net.hugmesh.modbff.federation.SessionExchangeService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import reactor.core.publisher.Mono;

/**
 * The headers of a moderation-delegate call to admin-bff (hugmesh-admin-bff-api#110, operator
 * answer B):
 * <ul>
 *   <li>{@code Authorization: Bearer <mod-bff's own token>} — the narrow
 *       {@code ROLE_MOD_DELEGATE} machine login ({@link ModDelegateTokenClient});</li>
 *   <li>{@value #ACTING_USER_HEADER}: the moderator's own Casdoor JWT, resolved exactly as
 *       {@link BearerForwardingFilter} resolves the bearer it forwards. Casdoor signed it, and
 *       admin-bff verifies it, takes the moderator's name as the audited actor and their brand
 *       as the scope, and requires MOD, ADMIN or SUPERADMIN in it;</li>
 *   <li>the shared internal-service header, when configured, because admin-bff's
 *       {@code /bff/internal/**} transport filter requires it on that whole prefix. It does
 *       not authorize anything on the delegate surface by itself.</li>
 * </ul>
 * With no moderator token to send the call is not made: it fails here, and the client's
 * circuit-breaker fallback reports it as degraded, never as a success.
 */
public final class ModerationDelegateFilter {

    /** Must match admin-bff's {@code ActingModeratorVerifier.HEADER}. */
    public static final String ACTING_USER_HEADER = "X-Acting-User-Token";

    private ModerationDelegateFilter() { }

    public static ExchangeFilterFunction of(Supplier<Mono<String>> serviceToken,
                                            ObjectProvider<SessionExchangeService> exchangeServiceProvider,
                                            String internalTokenHeader, String internalToken) {
        return of(serviceToken, p -> BearerForwardingFilter.callerBearer(p), exchangeServiceProvider,
                internalTokenHeader, internalToken);
    }

    /** Test seam: supply the caller-bearer lookup. */
    static ExchangeFilterFunction of(Supplier<Mono<String>> serviceToken,
                                     Function<ObjectProvider<SessionExchangeService>, Mono<String>> callerBearer,
                                     ObjectProvider<SessionExchangeService> exchangeServiceProvider,
                                     String internalTokenHeader, String internalToken) {
        String stamp = internalToken != null && !internalToken.isBlank() ? internalToken : null;
        String header = internalTokenHeader == null || internalTokenHeader.isBlank()
                ? "X-Internal-Token" : internalTokenHeader;
        return (request, next) -> callerBearer.apply(exchangeServiceProvider)
                .switchIfEmpty(Mono.error(() -> new IllegalStateException(
                        "no moderator token to act for; the moderation write was not sent")))
                .zipWith(Mono.defer(serviceToken))
                .map(tokens -> withHeaders(request, tokens.getT2(), tokens.getT1(), header, stamp))
                .flatMap(next::exchange);
    }

    private static ClientRequest withHeaders(ClientRequest request, String serviceToken, String moderatorToken,
                                             String internalHeader, String internalToken) {
        return ClientRequest.from(request).headers(h -> {
            h.set(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken);
            h.set(ACTING_USER_HEADER, moderatorToken);
            if (internalToken != null) {
                h.set(internalHeader, internalToken);
            }
        }).build();
    }
}
