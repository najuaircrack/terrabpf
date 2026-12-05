# Install Terrabpf on Linux

## Requirements

- Linux on amd64 (`x86_64`) or arm64 (`aarch64`), with XDP BPF links, map-in-map, and map freezing. See the [verified kernel and driver matrix](Compatibility.md).
- Bpftool on root's `PATH` and bpffs mounted at `/sys/fs/bpf` when applying rules. Native XDP also requires driver support.
- For source builds, Go 1.24 or newer, Clang with the BPF backend, Make, and a host C compiler for the tests.
- For the lab, iproute2, iputils, util-linux, jq, and Python 3.

## Install dependencies

On Debian with a packaged `bpftool`:

```sh
sudo apt update
sudo apt install build-essential clang bpftool iproute2 iputils-ping util-linux jq python3
```

On Ubuntu, use the Linux tools package for your kernel when your distribution does not offer a standalone `bpftool` package:

```sh
sudo apt update
sudo apt install build-essential clang linux-tools-common "linux-tools-$(uname -r)" \
  iproute2 iputils-ping util-linux jq python3
sudo bpftool version
```

For a custom Ubuntu kernel without a matching package, install the distro's `linux-tools-generic` package, then locate the real executable under `/usr/lib/linux-tools/` and install it to `/usr/local/sbin/bpftool`. Check `sudo bpftool version` afterwards. On Alpine 3.22 with its community repository enabled, install `build-base clang go bpftool iproute2 iputils util-linux jq python3 bash` with `apk`.

Install Go 1.24 or newer and ensure `go version` and `clang -print-targets` work. The Clang output should include a BPF target. [Go installation instructions](https://go.dev/doc/install)

## Build from source

```sh
git clone https://github.com/najuaircrack/terrabpf.git
cd terrabpf
make all
make test
sudo bash tests/linux.sh
sudo make install
```

The default install puts `terrabpf` in `/usr/local/bin` and the eBPF object in `/usr/local/lib/terrabpf`. For a custom prefix or an unpacked archive, supply `--object /path/to/terrabpf.bpf.o` on first attachment.

## Use a release archive

When a version is available, download its `terrabpf-vVERSION-linux-amd64.tar.gz` or `terrabpf-vVERSION-linux-arm64.tar.gz` and `SHA256SUMS` from the same release. Check the archive before extracting it.

```sh
archive='terrabpf-vVERSION-linux-amd64.tar.gz'
awk -v file="$archive" '$2 == file' SHA256SUMS | sha256sum -c -
tar -xzf "$archive"
cd "${archive%.tar.gz}"
sudo install -D -m 0755 bin/terrabpf /usr/local/bin/terrabpf
sudo install -D -m 0644 lib/terrabpf/terrabpf.bpf.o \
  /usr/local/lib/terrabpf/terrabpf.bpf.o
terrabpf check examples/lab.terra
```

Substitute the actual version and architecture. The archive includes the CLI, object, license, and sample policy. Go and Clang are required only for source builds. [GitHub Releases](https://github.com/najuaircrack/terrabpf/releases)

## Uninstall

Detach active Terrabpf links in each namespace first. Remove the two installed files under your chosen prefix. Keep saved policies and any bpffs mount used by other programs. [Detach and cleanup](Operations.md)
