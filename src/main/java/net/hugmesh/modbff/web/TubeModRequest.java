package net.hugmesh.modbff.web;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.lang.Nullable;

/**
 * Body of {@code POST /bff/mod/tube/media/{hold,lift}} (hugmesh-tube-bff-api#9): the exact
 * media path of the one video, {@code /<domain>/<owner>/...}, and an optional reason. The
 * path is at most 512 characters, the width of the ledger's {@code target} column, where it
 * is recorded; the reason at most 1024, tube-bff's own limit.
 */
public record TubeModRequest(
        @NotBlank(message = "path is required")
        @Size(max = 512, message = "path is too long")
        String path,
        @Size(max = 1024, message = "reason is too long")
        @Nullable
        String reason) {
}
