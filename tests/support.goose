// Shared helpers for the test programs.
namespace support;
import std;

/// The value of the line `name: value` in a fixture file, or empty.
fn fixture(file: const u8[:], name: const u8[:]) -> const u8[:] {
    var i = 0;
    while i < file.len {
        var j = i;
        while j < file.len && file[j] != '\n' { j++; }
        var line = file[i..j];
        if line.len > 0 && line[line.len - 1] == '\r' { line = line[0..line.len - 1]; }
        if line.len > name.len + 2 && line[0..name.len] == name && line[name.len] == ':' && line[name.len + 1] == ' ' {
            return line[name.len + 2..line.len];
        }
        i = j + 1;
    }
    return file[0..0];
}
