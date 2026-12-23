package net.hugmesh.modbff;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.modbff.audit.ModAction;
import net.hugmesh.modbff.audit.ModActionRepository;
import net.hugmesh.modbff.config.SecurityConfig;
import net.hugmesh.modbff.external.BlockOutcome;
import net.hugmesh.modbff.external.MastodonAdminClient;
import net.hugmesh.modbff.federation.FederationApiClient;
import net.hugmesh.modbff.service.ModService;
import net.hugmesh.modbff.web.ApiExceptionHandler;
import net.hugmesh.modbff.web.ValidationExceptionHandler;
import java.time.LocalDateTime;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * Web-slice contract for the TUBE hold surface ({@code /bff/mod/tube/media/hold|lift},
 * hugmesh-tube-bff-api#9). The {@link ModService} is mocked (its role check, guards and
 * honest-outcome flow are unit-tested in {@code ModServiceTubeTest}); these tests pin the
 * HTTP contract: 200 applied, 202 not-applied with its note, a plain user 403, a service
 * 403/404 as a clean error, and the path and reason bounds before the service.
 */
@WebFluxTest(controllers = ModController.class)
@Import({SecurityConfig.class, DomainRegistry.class, ValidationExceptionHandler.class, ApiExceptionHandler.class})
class ModTubeControllerTest {

    private static final String PATH = "/brandx/carol/videos/v.mp4";
    private static final String BODY = "{\"path\":\"" + PATH + "\",\"reason\":\"report 42\"}";

    @Autowired ApplicationContext context;
    WebTestClient web;

    @BeforeEach
    void buildWebTestClient() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    @MockitoBean FederationApiClient federation;
    @MockitoBean MastodonAdminClient mastodon;
    @MockitoBean ModActionRepository audit;
    @MockitoBean ModService mod;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    private WebTestClient asUser() {
        return web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_USER")));
    }

    private WebTestClient asTubeMod() {
        return web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_USER"),
                new SimpleGrantedAuthority("ROLE_MOD"), new SimpleGrantedAuthority("ROLE_TUBE")));
    }

    private static ModService.TubeModResult result(String action, BlockOutcome outcome) {
        ModAction row = new ModAction("t-1", "mod:bob", action, "tube", PATH,
                "report 42", outcome.result(), LocalDateTime.parse("2026-12-23T00:00:00"));
        return new ModService.TubeModResult(row, outcome);
    }

    private WebTestClient.ResponseSpec post(WebTestClient c, String verb, String body) {
        return c.post().uri("/bff/mod/tube/media/" + verb)
                .contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange();
    }

    @Test
    void hold_ok_returns200Applied_withThePathAsTheLedgerTarget() {
        when(mod.tubeHide(eq(PATH), eq("report 42"), any()))
                .thenReturn(Mono.just(result("tube.hide", BlockOutcome.OK)));
        post(asTubeMod(), "hold", BODY).expectStatus().isOk()
                .expectBody()
                .jsonPath("$.state").isEqualTo("applied")
                .jsonPath("$.action.action").isEqualTo("tube.hide")
                .jsonPath("$.action.target").isEqualTo(PATH);
    }

    @Test
    void lift_ok_returns200Applied() {
        when(mod.tubeLift(eq(PATH), eq("report 42"), any()))
                .thenReturn(Mono.just(result("tube.lift", BlockOutcome.OK)));
        post(asTubeMod(), "lift", BODY).expectStatus().isOk()
                .expectBody().jsonPath("$.action.action").isEqualTo("tube.lift");
    }

    @Test
    void hold_degraded_returns202NotApplied_withTheNote() {
        when(mod.tubeHide(eq(PATH), any(), any()))
                .thenReturn(Mono.just(result("tube.hide", BlockOutcome.degraded("ConnectException"))));
        post(asTubeMod(), "hold", BODY).expectStatus().isAccepted()
                .expectBody()
                .jsonPath("$.state").isEqualTo("not-applied")
                .jsonPath("$.note").value((String n) ->
                        org.assertj.core.api.Assertions.assertThat(n).contains("tube-bff"));
    }

    @Test
    void plainUser_isForbidden_andTheServiceIsNotCalled() {
        post(asUser(), "hold", BODY).expectStatus().isForbidden();
        post(asUser(), "lift", BODY).expectStatus().isForbidden();
        verify(mod, never()).tubeHide(anyString(), any(), any());
        verify(mod, never()).tubeLift(anyString(), any(), any());
    }

    @Test
    void serviceForbidden_and404_surfaceAsCleanErrors() {
        when(mod.tubeHide(eq(PATH), any(), any()))
                .thenReturn(Mono.error(ApiException.forbidden("tube moderation requires ROLE_MOD and ROLE_TUBE")));
        post(asTubeMod(), "hold", BODY).expectStatus().isForbidden();
        when(mod.tubeLift(eq(PATH), any(), any()))
                .thenReturn(Mono.error(ApiException.notFound("no hold is in force on that video")));
        post(asTubeMod(), "lift", BODY).expectStatus().isNotFound();
    }

    @Test
    void missingOrOverlongPath_and_overlongReason_are400_beforeTheService() {
        post(asTubeMod(), "hold", "{\"reason\":\"x\"}").expectStatus().isBadRequest();
        post(asTubeMod(), "hold", "{\"path\":\"/" + "a".repeat(512) + "\"}").expectStatus().isBadRequest();
        post(asTubeMod(), "hold", "{\"path\":\"" + PATH + "\",\"reason\":\"" + "r".repeat(1025) + "\"}")
                .expectStatus().isBadRequest();
        verify(mod, never()).tubeHide(anyString(), any(), any());
    }
}
