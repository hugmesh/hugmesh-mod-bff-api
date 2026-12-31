package net.hugmesh.modbff.discordbridge;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Moderators manage which Discord channels are bridged to which Matrix rooms. One channel is linked to one room;
 * a moderator can add and remove links at run time, and the server list shows the channels the bot can see.
 * The whole {@code /bff/mod/**} surface is already gated to MOD, ADMIN and SUPERADMIN at the chain.
 */
@Tag(name = "discord-bridge")
@Validated
@RestController
@RequestMapping("/bff/mod/discord-bridge")
public class DiscordBridgeController {

    private static final String NUMERIC = "^[0-9]{1,20}$";

    private final DiscordBridgeClient bridge;

    public DiscordBridgeController(DiscordBridgeClient bridge) {
        this.bridge = bridge;
    }

    /** The body of a new link; the channel id stays text because Discord ids exceed what JSON numbers hold safely. */
    public record AddLink(
            @NotBlank @Pattern(regexp = NUMERIC, message = "discordChannelId must be a number") String discordChannelId,
            @NotBlank @Size(max = 255) @Pattern(regexp = "^![^\\s]+$", message = "matrixRoomId must be a room id such as !abc:example.org")
            String matrixRoomId) { }

    /** The room a channel is bridged to from now on. */
    public record SetRoom(
            @NotBlank @Size(max = 255) @Pattern(regexp = "^![^\\s]+$", message = "matrixRoomId must be a room id such as !abc:example.org")
            String matrixRoomId) { }

    @Operation(summary = "The Discord servers the bridge bot has joined, with their text channels.")
    @PreAuthorize("hasAnyRole('MOD','ADMIN')")
    @GetMapping(value = "/servers", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> servers() {
        return ready(() -> bridge.servers());
    }

    @Operation(summary = "The channel-to-room links now in force.")
    @PreAuthorize("hasAnyRole('MOD','ADMIN')")
    @GetMapping(value = "/links", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> links() {
        return ready(() -> bridge.links());
    }

    @Operation(summary = "The Matrix rooms a channel can be matched to: those the bridge bot is in and the public ones.")
    @PreAuthorize("hasAnyRole('MOD','ADMIN')")
    @GetMapping(value = "/rooms", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> rooms() {
        return ready(() -> bridge.rooms());
    }

    @Operation(summary = "Bridge one Discord channel to one Matrix room.")
    @PreAuthorize("hasAnyRole('MOD','ADMIN')")
    @PostMapping(value = "/links", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> add(@Valid @RequestBody AddLink body) {
        return ready(() -> bridge.addLink(Long.parseLong(body.discordChannelId()), body.matrixRoomId()));
    }

    @Operation(summary = "Bridge a Discord channel to this Matrix room, in place of the room it had.")
    @PreAuthorize("hasAnyRole('MOD','ADMIN')")
    @PutMapping(value = "/links/{channelId}", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> set(
            @PathVariable @Pattern(regexp = NUMERIC, message = "channelId must be a number") String channelId,
            @Valid @RequestBody SetRoom body) {
        return ready(() -> bridge.setLink(Long.parseLong(channelId), body.matrixRoomId()));
    }

    @Operation(summary = "Stop bridging one Discord channel.")
    @PreAuthorize("hasAnyRole('MOD','ADMIN')")
    @DeleteMapping(value = "/links/{channelId}", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> remove(
            @PathVariable @Pattern(regexp = NUMERIC, message = "channelId must be a number") String channelId) {
        return ready(() -> bridge.removeLink(Long.parseLong(channelId)));
    }

    private Mono<ResponseEntity<String>> ready(java.util.function.Supplier<Mono<ResponseEntity<String>>> call) {
        if (!bridge.configured()) {
            return Mono.just(ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).contentType(MediaType.APPLICATION_JSON)
                    .body("{\"error\":\"the Discord bridge is not set up on this mesh\"}"));
        }
        return call.get();
    }
}
