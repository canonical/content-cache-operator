# How to contribute

Please read the [main contributing guide](/CONTRIBUTING.md) first.

## Develop

To make contributions to this charm, you'll need a working
[development setup](https://documentation.ubuntu.com/juju/latest/user/howto/manage-your-deployment/manage-your-deployment-environment/).

The code for this charm can be downloaded as follows:

```
git clone https://github.com/canonical/content-cache-operator/
```

You can create an environment for development with `python3-venv`:

```bash
sudo apt install python3-venv
python3 -m venv venv
source venv/bin/activate
pip install tox
```

Install `tox` inside the virtual environment for testing.

### Test

This project uses `tox` for managing test environments. There are some pre-configured environments
that can be used for linting and formatting code when you're preparing contributions to the charm:

* ``tox``: Executes all of the basic checks and tests (``lint``, ``unit``, ``static``, and ``coverage-report``).
* ``tox -e fmt``: Runs formatting using ``black`` and ``isort``.
* ``tox -e lint``: Runs a range of static code analysis to check the code.
* ``tox -e static``: Runs other checks such as ``bandit`` for security issues.
* ``tox run -e integration``: Runs integration tests.
* ``tox -e unit``: Runs the unit tests.

Integration tests use the charm artifacts injected by the `opcli` plugin for `pytest`. Build both
charms from the repository root, then run the integration environment from `content-cache/`:

```shell
uv tool install "opcli[cli] @ git+https://github.com/canonical/charm-ci.git@v1.0.2"
opcli artifacts build
cd content-cache
tox run -e integration
```

The plugin discovers `build/artifacts.build.yaml` and supplies the built
`content-cache` and `content-cache-backends-config` charm paths automatically.

If you're iterating on integration tests, you can reuse all deployed applications and the
same model while running the basic tests:

```shell
tox run -e integration -- --keep-models --model test-cc --no-deploy -k test_basic
```

### Build the charm

Build the charm in this git repository using:

```shell
CHARMCRAFT_EXPERIMENTAL_MONOREPO=1 charmcraft pack
```

Charmcraft 4.5 or later is required. The experimental build mode gives the build access to
files outside the charm directory while the `uv` plugin installs the locked Python
dependencies.

### Deploy

```bash
# Create a model
juju add-model charm-dev
# Enable DEBUG logging
juju model-config logging-config="<root>=INFO;unit=DEBUG"
# Deploy the charm
juju deploy ./content-cache_ubuntu-24.04-amd64.charm 
```
