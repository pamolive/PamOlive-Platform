# Test-only PNG/JPEG decoder candidate

`paint_probe.c` is a diagnostic replacement candidate for the one Pillow use
in `tests/fixtures/paint.py`. It reads a bounded image from stdin and returns
zero for a target color, one for a valid image without it, and two for invalid
input. The 4 MiB input, 4 million pixel and 4,096 distinct-color limits follow
the existing test oracle. It uses libpng and libjpeg; it contains no network
code and is not included in the product image.

The three committed images are synthetic. Before creating the candidate,
Pillow 13.0.0 returned true for `match.png` and `match.jpg` and false for
`highcolors.png`. The isolated CI job compiles the helper with hardening and
checks those same outcomes and malformed input. This is a feasibility test,
not an authorization to remove Pillow from either test lock. The integration
must also prove parity on real synthetic RDP captures and preserve both native
and browser tests before the dependency can be removed.
