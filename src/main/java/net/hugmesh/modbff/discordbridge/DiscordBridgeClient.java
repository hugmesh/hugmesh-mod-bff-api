package net.hugmesh.modbff.discordbridge;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Thin client of the Discord bridge's admin API ({@code /admin/v1/servers}, {@code /admin/v1/links}). The bridge
 * owns the rules (a duplicate link is a 409, a channel the bot cannot see is a 422, a pinned link cannot be
 * removed), so its status and JSON body are relayed as they are.
 */
public class DiscordBridgeClient {

    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    private final WebClient http;

    DiscordBridgeClient(WebClient http) {
        this.http = http;
    }

    public boolean configured() {
        return http != null;
    }

    public Mono<ResponseEntity<String>> servers() {
        return relay(http.get().uri("/admin/v1/servers"));
    }

    public Mono<ResponseEntity<String>> links() {
        return relay(http.get().uri("/admin/v1/links"));
    }

    public Mono<ResponseEntity<String>> addLink(long discordChannelId, String matrixRoomId) {
        return relay(http.post().uri("/admin/v1/links")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("discord_channel_id", discordChannelId, "matrix_room_id", matrixRoomId)));
    }

    /** The Matrix rooms the bridge can see: those its bot is in and the public ones. */
    public Mono<ResponseEntity<String>> rooms() {
        return relay(http.get().uri("/admin/v1/rooms"));
    }

    /** Bridge the channel to this room, in place of the room it had. A refusal leaves the old bridge alone. */
    public Mono<ResponseEntity<String>> setLink(long discordChannelId, String matrixRoomId) {
        return relay(http.put().uri("/admin/v1/links/{cid}", discordChannelId)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("matrix_room_id", matrixRoomId)));
    }

    public Mono<ResponseEntity<String>> removeLink(long discordChannelId) {
        return relay(http.delete().uri("/admin/v1/links/{cid}", discordChannelId));
    }

    /** The server's people with their roles, its roles, and its channels' settings. */
    public Mono<ResponseEntity<String>> manage(long serverId) {
        return relay(http.get().uri("/admin/v1/servers/{sid}/manage", serverId));
    }

    /** Give or take a role. {@code by} is written to the Discord server's audit log. */
    public Mono<ResponseEntity<String>> setRole(long serverId, long userId, long roleId, boolean give, String by,
                                                boolean mayGivePower) {
        return relay(http.post().uri("/admin/v1/servers/{sid}/members/{uid}/roles/{rid}", serverId, userId, roleId)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("give", give, "by", by, "may_give_power", mayGivePower)));
    }

    /** Change a channel's name, topic or slow mode; what is null stays. */
    public Mono<ResponseEntity<String>> setChannel(long serverId, long channelId, String name, String topic,
                                                   Integer slowmode, String by) {
        Map<String, Object> body = new HashMap<>(Map.of("by", by));
        if (name != null) body.put("name", name);
        if (topic != null) body.put("topic", topic);
        if (slowmode != null) body.put("slowmode", slowmode);
        return relay(http.post().uri("/admin/v1/servers/{sid}/channels/{cid}", serverId, channelId)
                .contentType(MediaType.APPLICATION_JSON).bodyValue(body));
    }

    private static Mono<ResponseEntity<String>> relay(WebClient.RequestHeadersSpec<?> request) {
        return request.exchangeToMono(r -> r.bodyToMono(String.class).defaultIfEmpty("{}")
                        .map(body -> ResponseEntity.status(r.statusCode().is5xxServerError() ? HttpStatus.BAD_GATEWAY : r.statusCode())
                                .contentType(MediaType.APPLICATION_JSON).body(body)))
                .timeout(TIMEOUT)
                .onErrorResume(e -> Mono.just(ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                        .contentType(MediaType.APPLICATION_JSON).body("{\"error\":\"the Discord bridge could not be reached\"}")));
    }
}
