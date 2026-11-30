# Kali release bundle

`scripts/build-kali-release.py` assembles a versioned tarball with an offline,
hash-pinned Python virtual environment, a wheelhouse for later inspection,
and the non-Kali executables declared in `packaging/kali-extras.json`. The
inventory also names the commands expected from the Kali base image. The
builder fails if any declared command, distribution, executable, license,
or base command is missing. It never downloads a dependency. Aranum is copied
from its source tree because that repository does not publish an installable
wheel; the bundle includes only its declared runtime files.

Build on the same Kali CPU architecture and Python minor version as the
target. The requirements file must list **every** wheel in the dependency
closure as one `name==version --hash=sha256:<digest>` line. Put those wheels
in a directory outside the source tree. Supply a source path and license file
for each binary command in the inventory, including the ProjectDiscovery
`httpx` binary. Supply the Aranum source directory. The Python `httpx` console
command is a different tool and does not satisfy this binary input.
`bloodyAD` must be present as a console script in the locked wheel set;
`pyNfsClient` and a pinned Impacket build must be present as distributions.
The inventory creates Kali-style `impacket-*` aliases in the venv for the
upstream `*.py` entry points. The pinned Impacket build must pass the ADCS
relay CSR path used in the owned-lab proof. Update the inventory whenever a
new runtime tool is required.

Example with placeholder paths:

```sh
python3 scripts/build-kali-release.py \
  --version 7.0.1 \
  --requirements /release-input/requirements.lock \
  --wheelhouse /release-input/wheels \
  --source aranum=/release-input/aranum \
  --binary kerbrute=/release-input/bin/kerbrute \
  --binary ligolo-proxy=/release-input/bin/ligolo-proxy \
  --binary ligolo-agent=/release-input/bin/ligolo-agent \
  --binary httpx=/release-input/bin/httpx \
  --license kerbrute=/release-input/licenses/kerbrute.LICENSE \
  --license ligolo-proxy=/release-input/licenses/ligolo.LICENSE \
  --license ligolo-agent=/release-input/licenses/ligolo.LICENSE \
  --license httpx=/release-input/licenses/httpx.LICENSE \
  --output /release-output/purplesploit-7.0.1-kali.tar.gz
```

The command prints the archive SHA-256. It refuses an existing output path.
The tarball carries `manifest.json` with an SHA-256 for each regular file.
After extraction, `./run purplesploit ...` or `./run aranum ...` dispatches
through the bundled venv. The wrapper also checks CPU architecture and Python
minor version. Its shebangs are rewritten for relocation; activation scripts
are deliberately omitted because they embed the builder's temporary path.
Native Kali tools remain supplied by the target's base image.

Before publishing, extract the **exact tarball** into a clean Kali fixture,
verify every manifest hash, run every bundled command, and run the operator
scan → reviewed hop → rescan and automatic hopping qualification. The release
tag and GitHub release are created only after the IOC matrix and full project
completion gates are green. Store the large tarball outside Git and attach it
to the release with its SHA-256 and qualification record.
