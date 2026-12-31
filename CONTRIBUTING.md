# Contributing

This is an early independent project. Feedback from WordPress administrators and migration engineers is welcome. Please do not include production database dumps, proprietary site code, credentials or users' personal data.

1. Reproduce the issue on a **synthetic** fixture (see examples/generate_demo.py).
2. Describe expected and actual output, Python and OS versions, and a minimal local command.
3. For changes, add a regression test covering that fixture.
4. Run `python -m unittest discover -s tests -v`.
5. Explain limitations and compatibility changes in the pull request.

Keep the CLI offline and read-only; do not introduce telemetry. Avoid external dependencies where possible. New archive formats and validation logic must not extract files or execute any supplied code.
