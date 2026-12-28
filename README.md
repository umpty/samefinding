<img src=".github/logo.svg" width="72" height="72" alt="">

# samefinding

Recognises the same finding in the result files of several security scanners and says why it is the same.

Not released yet.

## Install and update

```sh
uv tool install git+https://github.com/umpty/samefinding@release
uv tool upgrade samefinding
```

As a library: `uv add git+https://github.com/umpty/samefinding --branch release`, and `uv lock --upgrade-package samefinding` to update.

## Usage

```sh
samefinding world
```

```python
from samefinding import greet

greet("world")
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
