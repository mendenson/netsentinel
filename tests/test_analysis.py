from netsentinel.analysis import count_protocols

def test_count_protocols():
    packets = [
        {"protocol": "TCP"},
        {"protocol": "UDP"},
        {"protocol": "TCP"},
        {"protocol": "ICMP"}
    ]

    result = count_protocols(packets)

    assert result == {
        "TCP": 2,
        "UDP": 1,
        "ICMP": 1
    }

def test_count_protocols_empty():
    assert count_protocols([]) == {}