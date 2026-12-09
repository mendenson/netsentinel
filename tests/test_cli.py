import sys
import pytest

from netsentinel import capture

# Test valid command-line arguments
def test_valid_arguments(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "netsentinel",
            "--interface", "lo",
            "--count", "50",
            "--timeout", "30"
        ]
    )

    monkeypatch.setattr(
        capture,
        "list_interfaces",
        lambda: ["lo"]
    )

    args = capture.parse_arguments()

    assert args.interface == "lo"
    assert args.count == 50
    assert args.timeout == 30
    assert args.analyze is False

# Test rejection of invalid command-line arguments
@pytest.mark.parametrize(
    "argument, value",
    [
        ("--count", "-10"),
        ("--count", "0"),
        ("--count", "1001"),
        ("--count", "abc"),
        ("--timeout", "0"),
        ("--timeout", "-1"),
        ("--timeout", "301"),
        ("--interface", "fake0")
    ]
)

def test_invalid_arguments(monkeypatch, argument, value):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", argument, value]
    )

    monkeypatch.setattr(
        capture, "list_interfaces", lambda: ["lo"]
    )

    with pytest.raises(SystemExit) as error:
        capture.parse_arguments()

    assert error.value.code == 2

# Test valid boundary values
@pytest.mark.parametrize(
    "count, timeout",
    [
        (1, 1),
        (1000, 300)
    ]
)

def test_valid_boundaries(monkeypatch, count, timeout):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel",
         "--count", str(count),
         "--timeout", str(timeout)
        ]
    )

    monkeypatch.setattr(
        capture, "list_interfaces", lambda: ["lo"]
    )

    args = capture.parse_arguments()

    assert args.count == count
    assert args.timeout == timeout

def test_analyze_argument(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", "--interface", "lo", "--analyze"]
    )

    monkeypatch.setattr(
        capture,
        "list_interfaces",
        lambda: ["lo"]
    )

    args = capture.parse_arguments()

    assert args.analyze is True