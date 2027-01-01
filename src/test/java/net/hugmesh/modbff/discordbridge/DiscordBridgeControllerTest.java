package net.hugmesh.modbff.discordbridge;

import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.modbff.config.SecurityConfig;
import net.hugmesh.modbff.web.ApiExceptionHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

@WebFluxTest(controllers = DiscordBridgeController.class)
@Import({SecurityConfig.class, DomainRegistry.class, ApiExceptionHandler.class})
class DiscordBridgeControllerTest {

    @Autowired ApplicationContext context;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean DiscordBridgeClient bridge;
    WebTestClient web;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(bridge.configured()).thenReturn(true);
    }

    private WebTestClient asMod() {
        return web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_MOD")));
    }

    private static Mono<ResponseEntity<String>> json(HttpStatus status, String body) {
        return Mono.just(ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body));
    }

    @Test
    void anonymousIsUnauthorizedAndAPlainUserIsForbidden() {
        web.get().uri("/bff/mod/discord-bridge/links").exchange().expectStatus().isUnauthorized();
        web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_USER")))
                .get().uri("/bff/mod/discord-bridge/links").exchange().expectStatus().isForbidden();
        verify(bridge, never()).links();
    }

    @Test
    void aModeratorSeesTheServersAndTheLinks() {
        when(bridge.servers()).thenReturn(json(HttpStatus.OK, "{\"servers\":[]}"));
        when(bridge.links()).thenReturn(json(HttpStatus.OK, "{\"links\":[]}"));
        asMod().get().uri("/bff/mod/discord-bridge/servers").exchange().expectStatus().isOk().expectBody(String.class).isEqualTo("{\"servers\":[]}");
        asMod().get().uri("/bff/mod/discord-bridge/links").exchange().expectStatus().isOk().expectBody(String.class).isEqualTo("{\"links\":[]}");
    }

    @Test
    void addingALinkRelaysTheBridgesAnswerIncludingItsRefusals() {
        when(bridge.addLink(eq(123456789012345678L), eq("!room:example.org"))).thenReturn(json(HttpStatus.CREATED, "{\"links\":[]}"));
        when(bridge.addLink(eq(5L), eq("!room:example.org"))).thenReturn(json(HttpStatus.CONFLICT, "{\"error\":\"already linked\"}"));
        asMod().post().uri("/bff/mod/discord-bridge/links").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"discordChannelId\":\"123456789012345678\",\"matrixRoomId\":\"!room:example.org\"}")
                .exchange().expectStatus().isCreated();
        asMod().post().uri("/bff/mod/discord-bridge/links").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"discordChannelId\":\"5\",\"matrixRoomId\":\"!room:example.org\"}")
                .exchange().expectStatus().isEqualTo(HttpStatus.CONFLICT);
    }

    @Test
    void aMalformedLinkNeverReachesTheBridge() {
        asMod().post().uri("/bff/mod/discord-bridge/links").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"discordChannelId\":\"abc\",\"matrixRoomId\":\"!room:example.org\"}")
                .exchange().expectStatus().isBadRequest();
        asMod().post().uri("/bff/mod/discord-bridge/links").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"discordChannelId\":\"5\",\"matrixRoomId\":\"#alias:example.org\"}")
                .exchange().expectStatus().isBadRequest();
        verify(bridge, never()).addLink(anyLong(), eq("!room:example.org"));
    }

    @Test
    void aModeratorSeesTheRoomsAndMovesAChannelToAnother() {
        when(bridge.rooms()).thenReturn(json(HttpStatus.OK, "{\"rooms\":[]}"));
        when(bridge.setLink(7L, "!room:example.org")).thenReturn(json(HttpStatus.OK, "{\"links\":[]}"));
        asMod().get().uri("/bff/mod/discord-bridge/rooms").exchange().expectStatus().isOk().expectBody(String.class).isEqualTo("{\"rooms\":[]}");
        asMod().put().uri("/bff/mod/discord-bridge/links/7").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"matrixRoomId\":\"!room:example.org\"}").exchange().expectStatus().isOk();
        asMod().put().uri("/bff/mod/discord-bridge/links/7").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"matrixRoomId\":\"#alias:example.org\"}").exchange().expectStatus().isBadRequest();
        verify(bridge, never()).setLink(7L, "#alias:example.org");
    }

    @Test
    void aPlainUserSeesNoRoomsAndMovesNothing() {
        WebTestClient plain = web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_USER")));
        plain.get().uri("/bff/mod/discord-bridge/rooms").exchange().expectStatus().isForbidden();
        plain.put().uri("/bff/mod/discord-bridge/links/7").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"matrixRoomId\":\"!room:example.org\"}").exchange().expectStatus().isForbidden();
        verify(bridge, never()).rooms();
    }

    @Test
    void removingALinkNeedsANumericChannelId() {
        when(bridge.removeLink(7L)).thenReturn(json(HttpStatus.OK, "{\"links\":[]}"));
        asMod().delete().uri("/bff/mod/discord-bridge/links/7").exchange().expectStatus().isOk();
        asMod().delete().uri("/bff/mod/discord-bridge/links/x7").exchange().expectStatus().isBadRequest();
    }

    @Test
    void aMeshWithoutTheBridgeAnswers503() {
        when(bridge.configured()).thenReturn(false);
        asMod().get().uri("/bff/mod/discord-bridge/links").exchange().expectStatus().isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }
}
