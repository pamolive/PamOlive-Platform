# Test-only PNG/JPEG decoder candidate

`tests/fixtures/paint_probe.c` is a replacement for the one Pillow use
in `tests/fixtures/paint.py`. It reads a bounded image from stdin and returns
zero for a target color, one for a valid image without it, and two for invalid
input. The 4 MiB input, 4 million pixel and 4,096 distinct-color limits follow
the existing test oracle. It uses libpng and libjpeg; it contains no network
code and is not included in the product image.

The three committed images are synthetic. Before creating the candidate,
Pillow 13.0.0 returned true for `match.png` and `match.jpg` and false for
`highcolors.png`. The isolated CI job compiles the helper with hardening and
checks those same outcomes and malformed input. The native-test Docker target
and the headless runner compile the same source. The production image does not
include this executable. Native and browser RDP gates must pass before this
remediation is considered qualified.

The active Python material set is versioned as
`deploy/python_materials_no_pillow.py` and
`deploy/python-materials.no-pillow.linux-amd64.json`. Its native-test lock is
`deploy/requirements-python-native-test-active-linux.lock`, which has no package
line, and the active Dockerfile installs no Python test-only wheel. The older
module, manifest and root native-test lock remain byte-exact because several
historical qualification campaigns pin them. Their Pillow row describes an
archived input; it is never copied into or installed by the active image. The
P2 CI acquisition uses the active set while its earlier evidence stays
available for independent verification.

The same active material set pins Django 5.2.20 and its exact public PyPI wheel
digest after the security advisories affecting 5.2.19. Its separate active
runtime lock is `deploy/requirements-python-runtime-active-linux.lock`; the
original root runtime lock is retained for the historical verifier and is not
copied into the image or used to install the application. The prior 5.2.19
manifest remains frozen solely for historical verification. Application and
image promotion still require the complete security and PostgreSQL CI gates.
