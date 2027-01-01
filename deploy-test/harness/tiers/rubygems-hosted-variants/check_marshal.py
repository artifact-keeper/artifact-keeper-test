"""Check the fixture's Marshal 4.8 wire fields without loading Ruby objects."""

import io
import sys
import zlib

LIMIT = 65536
DARWIN = "arm64-darwin"
LINUX = "x86_64-linux"
VARIANTS = [("10.0.0", DARWIN), ("10.0.0", LINUX)]
INDEXES = {
    "releases": VARIANTS + [("10.1.0", DARWIN), ("9.9.0", LINUX)],
    "latest": [("10.1.0", DARWIN), ("10.0.0", LINUX)],
    "prerelease": [("11.0.0.rc1", LINUX)],
}


def expect(actual, expected):
    if actual != expected:
        raise ValueError(f"expected {expected!r}, got {actual!r}")


class Reader:
    """Only the fixed sequences of tags used by this tier. No object dispatch."""

    def __init__(self, data):
        self.stream = io.BytesIO(data)
        self.symbols = []
        self.tag(b"\x04\x08")

    def tag(self, expected):
        expect(self.stream.read(len(expected)), expected)

    def number(self):
        # Marshal's compact nonnegative integers and little-endian lengths.
        n = self.stream.read(1)[0]
        if n == 0:
            return 0
        if 6 <= n <= 127:
            return n - 5
        if 1 <= n <= 4:
            return int.from_bytes(self.stream.read(n), "little")
        raise ValueError("unexpected integer")

    def blob(self):
        size = self.number()
        if size > LIMIT:
            raise ValueError("oversized string")
        data = self.stream.read(size)
        expect(len(data), size)
        return data

    def symbol(self, name):
        kind = self.stream.read(1)
        if kind == b":":
            self.symbols.append(self.blob())
            expect(self.symbols[-1], name)
        else:
            expect(kind, b";")
            expect(self.symbols[self.number()], name)

    def array(self, count):
        self.tag(b"[")
        expect(self.number(), count)

    def string(self):
        self.tag(b'I"')
        value = self.blob().decode("utf-8")
        expect(self.number(), 1)
        self.symbol(b"E")
        self.tag(b"T")
        return value

    def version(self):
        self.tag(b"U")
        self.symbol(b"Gem::Version")
        self.array(1)
        return self.string()

    def requirement(self):
        self.tag(b"U")
        self.symbol(b"Gem::Requirement")
        self.array(1)
        self.array(1)
        self.array(2)
        return self.string(), self.version()


def check_quick(outer):
    outer.tag(b"u")
    outer.symbol(b"Gem::Specification")
    spec = Reader(outer.blob())
    spec.array(19)
    spec.string()  # RubyGems version
    spec.tag(b"i")
    spec.number()  # specification version
    expect(spec.string(), "platform-demo")
    expect(spec.version(), "10.0.0")
    spec.tag(b"0")  # date
    spec.string()  # summary
    expect(spec.requirement(), (">=", "3.4"))
    spec.requirement()  # required_rubygems_version
    expect(spec.string(), LINUX)  # field 8: original_platform
    spec.array(0)  # dependencies
    spec.string()  # rubyforge_project
    spec.array(2)
    expect([spec.string(), spec.string()], ["demo@example.test", "support@example.test"])
    spec.array(1)
    expect(spec.string(), "LinuxAuthor")
    spec.tag(b"00T")  # description, homepage, has_rdoc
    expect(spec.string(), LINUX)  # field 16: platform
    spec.array(1)
    expect(spec.string(), "MIT")
    spec.tag(b"{\x00")  # empty metadata hash
    expect(spec.stream.read(), b"")


def check_index(reader, mode):
    reader.tag(b"[")
    count = reader.number()
    if count > 5:
        raise ValueError(f"unexpected index size {count}")
    rows = []
    for _ in range(count):
        reader.array(3)
        expect(reader.string(), "platform-demo")
        rows.append((reader.version(), reader.string()))
    if mode == "variants":
        rows = [row for row in rows if row[0] == "10.0.0"]
        expected = VARIANTS
    else:
        expected = INDEXES[mode]
    expect(sorted(rows), sorted(expected))


if __name__ == "__main__":
    mode, path = sys.argv[1:]
    inflater = zlib.decompressobj(15 if mode == "quick" else 31)
    with open(path, "rb") as response:
        payload = inflater.decompress(response.read(LIMIT), LIMIT)
    if not inflater.eof or inflater.unused_data:
        sys.exit(f"{mode}: truncated, oversized or trailing compressed data")
    reader = Reader(payload)
    if mode == "quick":
        check_quick(reader)
    else:
        check_index(reader, mode)
    expect(reader.stream.read(), b"")
