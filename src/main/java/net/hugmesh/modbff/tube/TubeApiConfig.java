package net.hugmesh.modbff.tube;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.netty.http.client.HttpClient;
import net.hugmesh.modbff.federation.BearerForwardingFilter;
import net.hugmesh.modbff.federation.FederationHttpClientSsl;
import net.hugmesh.modbff.federation.SessionExchangeService;

/**
 * Wires the {@link HttpTubeModClient} on a reactive {@link WebClient} pointed at
 * hugmesh-tube-bff-api (hugmesh-tube-bff-api#9). The base URL defaults to the in-cluster
 * service DNS ({@code tube-bff.base-url}, the {@code hugmesh-tube} namespace) and is
 * overridable per env. Same shape as {@code OwncastApiConfig}: the
 * {@link FederationHttpClientSsl} client-presentation machinery (mTLS is config-only), and
 * the caller's bearer forwarded so tube-bff sees the real moderator and re-derives the
 * brand from the same validated issuer.
 *
 * <p>Tube is an optional service. On a cluster without it the hold call fails to connect,
 * which the client reports as {@code degraded} (202 not-applied), never as a success.
 */
@Configuration(proxyBeanMethods = false)
public class TubeApiConfig {

    @Bean
    WebClient tubeBffWebClient(
            WebClient.Builder builder,
            FederationHttpClientSsl mtls,
            @Value("${tube-bff.base-url:http://hugmesh-tube-bff-api.hugmesh-tube.svc.cluster.local:8080}")
            String baseUrl,
            ObjectProvider<SessionExchangeService> sessionExchangeServiceProvider) {
        HttpClient httpClient = mtls.customize(HttpClient.create());
        return builder
                .baseUrl(baseUrl)
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .filter(BearerForwardingFilter.forwardCallerToken(sessionExchangeServiceProvider))
                .build();
    }

    @Bean
    TubeModClient tubeModClient(WebClient tubeBffWebClient) {
        return new HttpTubeModClient(tubeBffWebClient);
    }
}
