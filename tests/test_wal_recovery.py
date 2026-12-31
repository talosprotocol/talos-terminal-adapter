import json
from pathlib import Path

import pytest
from terminal_adapter.domain.session_manager import TerminalAction, WriteAheadLog


def action(key):
    return TerminalAction(action_id=key, session_id="test", command="example")


def test_reopen_and_append(tmp_path):
    def reopen():
        return WriteAheadLog("test", str(tmp_path))

    wal = reopen()
    wal.append(action("first"))
    wal.append(action("second"))
    path = Path(wal.wal_path)
    before = path.read_bytes()
    for _ in range(2):
        recovered = reopen()
        assert [a.action_id for a in recovered.recover()] == ["first", "second"]
        assert recovered.sequence == 2
        assert path.read_bytes() == before

    reopen().append(action("third"))
    assert [json.loads(line)["sequence"] for line in path.read_text().splitlines()] == [
        0,
        1,
        2,
    ]
    assert [a.action_id for a in reopen().recover()] == ["first", "second", "third"]


@pytest.mark.parametrize("tail", ["partial", "duplicate", "missing_newline", "gap"])
def test_invalid_tail_blocks_append_without_rewriting(tmp_path, tail):
    wal = WriteAheadLog("test", str(tmp_path))
    wal.append(action("first"))
    path = Path(wal.wal_path)
    row = json.loads(path.read_text())
    row["sequence"] = {"duplicate": 0, "gap": 2}.get(tail, 1)
    with path.open("a") as stream:
        stream.write("{" if tail == "partial" else json.dumps(row))
        if tail != "missing_newline":
            stream.write("\n")
    before = path.read_bytes()
    with pytest.raises(ValueError, match="line 2"):
        wal.recover()
    with pytest.raises(ValueError, match="line 2"):
        wal.append(action("blocked"))
    assert path.read_bytes() == before


def test_truncate_resets_sequence(tmp_path):
    wal = WriteAheadLog("test", str(tmp_path))
    wal.append(action("before"))
    wal.truncate()
    wal.append(action("after"))
    assert json.loads(Path(wal.wal_path).read_text())["sequence"] == 0
