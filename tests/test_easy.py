from log_analyzer.easy import analyze_log

def test_easy_parser_counts():
    result = analyze_log("samples/sample_auth.log")

    assert isinstance(result, dict)
    assert "ssh_attempts" in result
    assert "sudo_failures" in result
    assert "failed_logins" in result

    assert result["ssh_attempts"] > 0
    assert result["sudo_failures"] >= 1
