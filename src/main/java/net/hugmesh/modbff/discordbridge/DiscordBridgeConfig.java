package net.hugmesh.modbff.discordbridge;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * The Discord bridge's admin API as a {@link WebClient}. The bridge (hugmesh-discord-bridge) authenticates this
 * call with a shared admin token that is set from a secret, never inlined; a blank token or base URL means the
 * bridge is not set up and {@link DiscordBridgeController} answers 503.
 */
@Configuration(proxyBeanMethods = false)
public class DiscordBridgeConfig {

    @Bean
    DiscordBridgeClient discordBridgeClient(
            WebClient.Builder builder,
            @Value("${discord-bridge.base-url:}") String baseUrl,
            @Value("${discord-bridge.admin-token:}") String adminToken) {
        boolean configured = !baseUrl.isBlank() && adminToken.length() >= 24;
        WebClient http = configured
                ? builder.baseUrl(baseUrl).defaultHeader("Authorization", "Bearer " + adminToken).build()
                : null;
        return new DiscordBridgeClient(http);
    }
}
