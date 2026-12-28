import pytest

from netsentinel.analysis import (
    count_destination_ports,
    filter_packets,
)


@pytest.fixture
def records():
    return [
        {
            "protocol": "TCP",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.20",
            "dst_port": 53,
        },
        {
            "protocol": "UDP",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.21",
            "dst_port": 53,
        },
        {
            "protocol": "TCP",
            "src_ip": "192.0.2.11",
            "dst_ip": "192.0.2.21",
            "dst_port": 443,
        },
        {
            "protocol": "ICMP",
            "src_ip": "192.0.2.12",
            "dst_ip": "192.0.2.20",
            "dst_port": None,
        },
    ]


def test_count_destination_ports(records):
    result = count_destination_ports(
        records + [records[0]]
    )

    assert result == {
        "TCP/53": 2,
        "UDP/53": 1,
        "TCP/443": 1,
    }


def test_count_destination_ports_without_ports(records):
    assert count_destination_ports([records[3]]) == {}
    assert count_destination_ports([]) == {}


def test_count_destination_port_zero(records):
    packet = {**records[0], "dst_port": 0}

    assert count_destination_ports([packet]) == {
        "TCP/0": 1
    }

    assert filter_packets(
        [packet],
        destination_ports=[0],
    ) == [packet]


@pytest.mark.parametrize(
    "filters,indices",
    [
        ({}, [0, 1, 2, 3]),
        (
            {
                "protocols": [],
                "source_ips": [],
                "destination_ips": [],
                "destination_ports": [],
            },
            [0, 1, 2, 3],
        ),
        ({"protocols": ["TCP"]}, [0, 2]),
        ({"source_ips": ["192.0.2.10"]}, [0, 1]),
        ({"destination_ips": ["192.0.2.21"]}, [1, 2]),
        ({"destination_ports": [53]}, [0, 1]),
        (
            {
                "protocols": ["TCP"],
                "source_ips": ["192.0.2.10"],
                "destination_ips": ["192.0.2.20"],
                "destination_ports": [53],
            },
            [0],
        ),
        (
            {
                "protocols": ["UDP"],
                "destination_ips": ["192.0.2.20"],
            },
            [],
        ),
        (
            {"destination_ports": [53, 443]},
            [0, 1, 2],
        ),
    ],
)
def test_filter_packets(records, filters, indices):
    original = [packet.copy() for packet in records]

    result = filter_packets(records, **filters)

    assert result == [original[i] for i in indices]
    assert records == original