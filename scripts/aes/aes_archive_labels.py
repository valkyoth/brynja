"""Label conventions and field checks for the archived partial record."""

WIDTHS = [16, 24, 32]
PATHS = ["public", "encrypt", "decrypt"]
REPLICAS = ("primary", "complemented")


def require(condition):
    if not condition:
        raise ValueError("invalid partial emitted-site map")


def fields(value, names):
    require(type(value) is dict and set(value) == set(names.split()))


def labels(artifact):
    """Stable context labels; repeated loop hits are not separate code sites."""
    for width in WIDTHS:
        for path in PATHS:
            for replica in REPLICAS:
                base = (f'{artifact["binary_sha256"][:16]}/local-key-copy/'
                        f'aes{width * 8}/{path}/{replica}')
                yield base + "/call"
                for byte_offset in artifact["word_offsets_by_width"][str(width)]:
                    yield base + f"/word{byte_offset}/load"
                    yield base + f"/word{byte_offset}/store"


def capture_labels(artifact, family):
    """Import/use capture contexts; word-copy offsets are not runtime coverage."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in PATHS:
                for replica in ("primary", "complemented"):
                    base = (f'{artifact["binary_sha256"][:16]}/{family["family"]}/'
                            f'aes{width * 8}/{owner}/{path}/{replica}')
                    yield base + "/capture-call"
                    yield base + "/copy-return"


def retained_labels(artifact):
    """Pre/post validation call contexts, not internal comparison sites."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in PATHS:
                base = (f'{artifact["binary_sha256"][:16]}/retained-key/'
                        f'aes{width * 8}/{owner}/{path}')
                yield base + "/pre-validation-call"
                yield base + "/post-validation-call"


def result_labels(artifact, family):
    """Transform return contexts, not mutations or comparison sites."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in PATHS:
                yield (f'{artifact["binary_sha256"][:16]}/{family["family"]}/'
                       f'aes{width * 8}/{owner}/{path}/transform-return')


def completion_labels(artifact):
    """Inner codeword store contexts only, not outer completion or permit."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in PATHS:
                yield (f'{artifact["binary_sha256"][:16]}/completion/'
                       f'aes{width * 8}/{owner}/{path}/inner-store')


def outer_completion_labels(artifact):
    """Operation-local outer store contexts, not completed lifecycle checks."""
    for width in WIDTHS:
        for path in PATHS:
            yield (f'{artifact["binary_sha256"][:16]}/completion/'
                   f'aes{width * 8}/operation-local/{path}/outer-store')


def permit_labels(artifact):
    """Healthy permit boundaries, not receipt internals or bypass passes."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in PATHS:
                base = (f'{artifact["binary_sha256"][:16]}/final-permit/'
                        f'aes{width * 8}/{owner}/{path}')
                for stage in ("entry", "deny-before-guarded-copy", "healthy-return"):
                    yield base + "/" + stage


def readback_labels(artifact):
    """Guarded-write call contexts, not full destination-check coverage."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in PATHS:
                base = (f'{artifact["binary_sha256"][:16]}/readbacks/'
                        f'aes{width * 8}/{owner}/{path}')
                yield base + "/guarded-forward"
                yield base + "/guarded-reverse"


def secret_destination_labels(artifact):
    """Actual secret destination call contexts, not fault passes."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in ("encrypt", "decrypt"):
                base = (f'{artifact["binary_sha256"][:16]}/secret-destination/'
                        f'aes{width * 8}/{owner}/{path}')
                for stage in ("entry", "staging", "actual-validation"):
                    yield base + "/" + stage


def actual_secret_readback_labels(artifact):
    """Two validator call sites share one helper; independence remains open."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in ("encrypt", "decrypt"):
                base = (f'{artifact["binary_sha256"][:16]}/readbacks/'
                        f'aes{width * 8}/{owner}/{path}')
                yield base + "/actual-secret-forward"
                yield base + "/actual-secret-reverse"


def secret_result_labels(artifact):
    """Healthy result construction, not the final caller handoff or a fault pass."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in ("encrypt", "decrypt"):
                base = (f'{artifact["binary_sha256"][:16]}/secret-destination/'
                        f'aes{width * 8}/{owner}/{path}')
                for stage in ("lifecycle-complete-call", "result-pointer-store",
                              "result-length-store"):
                    yield base + "/" + stage


def secret_caller_labels(artifact):
    """Fixture-specific call/return contexts, not a final-handoff fault test."""
    for width in WIDTHS:
        for owner in ("cached", "operation-local"):
            for path in ("encrypt", "decrypt"):
                base = (f'{artifact["binary_sha256"][:16]}/secret-destination/'
                        f'aes{width * 8}/{owner}/{path}')
                yield base + "/fixture-call"
                yield base + "/fixture-return"
