"""Tests for the supply chain dependency scanner."""

from app.services.supply_chain_scanner import (
    _classify_dependencies,
    _extract_external_scripts,
    _extract_external_resources,
)


class TestExternalScriptExtraction:
    def test_extracts_external_scripts(self):
        html = '''
        <html>
        <head>
            <script src="https://cdn.example.com/lib.js"></script>
            <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"></script>
        </head>
        </html>
        '''
        scripts = _extract_external_scripts(html, "mysite.com")
        assert len(scripts) == 2
        assert scripts[0]["host"] == "cdn.example.com"

    def test_ignores_same_domain_scripts(self):
        html = '<script src="https://mysite.com/app.js"></script>'
        scripts = _extract_external_scripts(html, "mysite.com")
        assert len(scripts) == 0

    def test_handles_protocol_relative_urls(self):
        html = '<script src="//cdn.example.com/lib.js"></script>'
        scripts = _extract_external_scripts(html, "mysite.com")
        assert len(scripts) == 1
        assert scripts[0]["url"].startswith("https://")

    def test_ignores_relative_urls(self):
        html = '<script src="/static/app.js"></script>'
        scripts = _extract_external_scripts(html, "mysite.com")
        assert len(scripts) == 0

    def test_deduplicates(self):
        html = '''
        <script src="https://cdn.example.com/lib.js"></script>
        <script src="https://cdn.example.com/lib.js"></script>
        '''
        scripts = _extract_external_scripts(html, "mysite.com")
        assert len(scripts) == 1


class TestResourceExtraction:
    def test_extracts_iframes(self):
        html = '<iframe src="https://external.com/widget"></iframe>'
        resources = _extract_external_resources(html, "mysite.com")
        assert len(resources) == 1
        assert resources[0]["type"] == "iframe"

    def test_extracts_external_stylesheets(self):
        html = '<link href="https://fonts.googleapis.com/css?family=Roboto" rel="stylesheet">'
        resources = _extract_external_resources(html, "mysite.com")
        assert len(resources) == 1
        assert resources[0]["type"] == "stylesheet/link"


class TestDependencyClassification:
    def test_identifies_trackers(self):
        scripts = [{"url": "https://www.google-analytics.com/analytics.js", "host": "www.google-analytics.com", "path": "/analytics.js"}]
        result = _classify_dependencies(scripts, [])
        assert len(result["trackers"]) == 1
        assert result["trackers"][0]["provider"] == "Google Analytics"

    def test_identifies_risky_polyfill(self):
        scripts = [{"url": "https://polyfill.io/v3/polyfill.min.js", "host": "polyfill.io", "path": "/v3/polyfill.min.js"}]
        result = _classify_dependencies(scripts, [])
        assert len(result["risky_dependencies"]) == 1
        assert result["risky_dependencies"][0]["risk_level"] == "critical"

    def test_cdn_libraries_categorized(self):
        scripts = [{"url": "https://cdn.example.com/lib.js", "host": "cdn.example.com", "path": "/lib.js"}]
        result = _classify_dependencies(scripts, [])
        assert len(result["cdn_libraries"]) == 1

    def test_empty_input(self):
        result = _classify_dependencies([], [])
        assert result["trackers"] == []
        assert result["risky_dependencies"] == []
