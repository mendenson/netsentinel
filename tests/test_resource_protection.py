"""Validate capture resource protection controls."""
import pytest
from unittest.mock import Mock, ANY
from netsentinel import capture

@pytest.mark.parametrize(
    "count, timeout",
    [
        (0, 15),
        (-1, 15),
        (1001, 15),
        (1.5, 15),
        (True, 15),
        ("10", 15),
        (10, 0),
        (10, -1),
        (10, 301),
        (10, 2.5),
        (10, True),
        (10, "15"),
    ]
)
def test_invalid_capture_limits(monkeypatch, count, timeout):

    mock_sniff = Mock()

    monkeypatch.setattr(capture, "sniff", mock_sniff)

    with pytest.raises(ValueError):
        capture.capture_packets(
            interface="lo",
            count=count,
            timeout=timeout
        )

    mock_sniff.assert_not_called()


@pytest.mark.parametrize(
    "count, timeout",
    [
        (1, 1),
        (1000, 300),
    ]
)
def test_valid_capture_boundaries(monkeypatch, count, timeout):

    mock_sniff = Mock(return_value=[])

    monkeypatch.setattr(capture, "sniff", mock_sniff)

    total_packets, records = capture.capture_packets(
        interface="lo",
        count=count,
        timeout=timeout
    )

    mock_sniff.assert_called_once_with(
        iface="lo",
        count=count,
        timeout=timeout,
        chainCC=True,
        store=False,
        prn=ANY
    )

    assert total_packets == 0
    assert records == []
