import pytest
import sys
import os
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scanner import base64_url_encode, parse_stats, get_file_report

def test_base64_url_encode():
    url = "https://example.com/test?q=1"
    encoded = base64_url_encode(url)
    assert isinstance(encoded, str)
    assert "=" not in encoded  # Без паддинга
    assert "https" not in encoded  # URL скрыт в base64

def test_parse_stats():
    mock_data = {
        "malicious": 3, "suspicious": 1, "harmless": 62, "undetected": 5,
        "timeout": 2, "failure": 0
    }
    res = parse_stats(mock_data)
    assert res == {"malicious": 3, "suspicious": 1, "harmless": 62, "undetected": 5}
    assert all(v >= 0 for v in res.values())

@patch("scanner.requests.get")
def test_get_file_report_success(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}
    }
    mock_get.return_value = mock_resp

    result = get_file_report("abc123def456")
    assert result is not None
    assert result["data"]["attributes"]["last_analysis_stats"]["malicious"] == 0
    mock_get.assert_called_once()