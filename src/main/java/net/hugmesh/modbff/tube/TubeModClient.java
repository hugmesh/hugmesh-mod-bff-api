package net.hugmesh.modbff.tube;

import net.hugmesh.modbff.external.BlockOutcome;
import reactor.core.publisher.Mono;

/**
 * The effector seam for tube moderation: a hold on one video in hugmesh-tube-bff-api
 * ({@code POST /bff/tube/mod/media/{hold,lift}}, hugmesh-tube-bff-api#9). Tube videos are
 * owner-private, so a moderator's hide is a hold: the video is signed and served for no one,
 * its owner included, until it is lifted.
 *
 * <p>An implementation follows the {@code OwncastModClient} contract: a success is a
 * SYNCHRONOUSLY applied effect ({@link BlockOutcome#OK}), a real 4xx contract answer (no
 * hold to lift, another brand's video, a malformed path) propagates as an error, and any
 * other failure resolves to {@link BlockOutcome#degraded(String)} so the ledger records the
 * honest outcome. {@link HttpTubeModClient} is the HTTP implementation.
 */
public interface TubeModClient {

    /** HOLD one video, by its exact media path {@code /<domain>/<owner>/...}. */
    Mono<BlockOutcome> hide(String path, String reason);

    /** LIFT the hold on one video. */
    Mono<BlockOutcome> lift(String path, String reason);
}
