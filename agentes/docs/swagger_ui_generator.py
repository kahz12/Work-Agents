import base64
import hashlib
import json
import os
from typing import Any, Dict

# An HTML parser closes a <script> block on the literal characters "</script>", even inside a
# JSON string or a type="application/json" element. Escaping '<', '>' and '&' prevents script
# breakout, and escaping U+2028/U+2029 avoids line-terminator issues in older JS engines.
_HTML_SCRIPT_JSON_ESCAPES = str.maketrans({
    "&": "\\u0026",
    "<": "\\u003c",
    ">": "\\u003e",
    "\u2028": "\\u2028",
    "\u2029": "\\u2029",
})

_SWAGGER_UI_VERSION = "5.18.2"
_SWAGGER_CSS_SRI = "sha384-rcbEi6xgdPk0iWkAQzT2F3FeBJXdG+ydrawGlfHAFIZG7wU6aKbQaRewysYpmrlW"
_SWAGGER_BUNDLE_SRI = "sha384-NXtFPpN61oWCuN4D42K6Zd5Rt2+uxeIT36R7kpXBuY9tLnZorzrJ4ykpqwJfgjpZ"
_SWAGGER_PRESET_SRI = "sha384-qr68CD0cvHa88PmVu7e1a58Ego4qvKtcvcLdS2a8Mo5zILI01gyIV9jVwJk7X2NU"

# Keeping the bootstrap script static (loading the spec from #openapi-spec via textContent)
# gives it a constant SHA-256 digest, so the page's CSP can authorise it by hash without
# allowing 'unsafe-inline' in script-src.
_INIT_SCRIPT = (
    "\n    window.onload = function() {\n"
    "        const specEl = document.getElementById('openapi-spec');\n"
    "        const spec = JSON.parse(specEl ? specEl.textContent : '{}');\n"
    "        window.ui = SwaggerUIBundle({\n"
    "            spec: spec,\n"
    "            dom_id: '#swagger-ui',\n"
    "            deepLinking: true,\n"
    "            presets: [\n"
    "                SwaggerUIBundle.presets.apis,\n"
    "                SwaggerUIStandalonePreset\n"
    "            ],\n"
    "            plugins: [\n"
    "                SwaggerUIBundle.plugins.DownloadUrl\n"
    "            ],\n"
    "            layout: \"StandaloneLayout\"\n"
    "        });\n"
    "    };\n    "
)

_INIT_SCRIPT_SHA256 = base64.b64encode(
    hashlib.sha256(_INIT_SCRIPT.encode("utf-8")).digest()
).decode("ascii")

_CSP_POLICY = (
    "default-src 'self' https://cdnjs.cloudflare.com; "
    f"script-src 'sha256-{_INIT_SCRIPT_SHA256}' https://cdnjs.cloudflare.com; "
    "style-src 'unsafe-inline' https://cdnjs.cloudflare.com; "
    "img-src 'self' data: https://validator.swagger.io; "
    "connect-src *; object-src 'none'; base-uri 'none';"
)


def _safe_json_for_html_script(spec_dict: Dict[str, Any]) -> str:
    """Serialise JSON safely for embedding inside an HTML <script> element."""
    return json.dumps(spec_dict).translate(_HTML_SCRIPT_JSON_ESCAPES)


class SwaggerUIGenerator:
    """
    Generates a self-contained HTML page that renders an OpenAPI 3.0 specification with
    Swagger UI. The spec is safely embedded in a JSON data block; Swagger UI itself loads
    from cdnjs with Subresource Integrity (SRI) and a strict script Content-Security-Policy.
    """

    SWAGGER_HTML_TEMPLATE = (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "    <meta charset=\"UTF-8\">\n"
        f"    <meta http-equiv=\"Content-Security-Policy\" content=\"{_CSP_POLICY}\">\n"
        "    <title>Swagger UI - Interactive API Documentation</title>\n"
        f"    <link rel=\"stylesheet\" type=\"text/css\" href=\"https://cdnjs.cloudflare.com/ajax/libs/swagger-ui/{_SWAGGER_UI_VERSION}/swagger-ui.css\" integrity=\"{_SWAGGER_CSS_SRI}\" crossorigin=\"anonymous\">\n"
        "    <style>\n"
        "        html { box-sizing: border-box; overflow: -moz-scrollbars-vertical; overflow-y: scroll; }\n"
        "        *, *:before, *:after { box-sizing: inherit; }\n"
        "        body { margin: 0; background: #fafafa; }\n"
        "    </style>\n"
        "</head>\n"
        "<body>\n"
        "    <div id=\"swagger-ui\"></div>\n"
        "    <script id=\"openapi-spec\" type=\"application/json\">__SPEC_JSON__</script>\n"
        f"    <script src=\"https://cdnjs.cloudflare.com/ajax/libs/swagger-ui/{_SWAGGER_UI_VERSION}/swagger-ui-bundle.js\" integrity=\"{_SWAGGER_BUNDLE_SRI}\" crossorigin=\"anonymous\"></script>\n"
        f"    <script src=\"https://cdnjs.cloudflare.com/ajax/libs/swagger-ui/{_SWAGGER_UI_VERSION}/swagger-ui-standalone-preset.js\" integrity=\"{_SWAGGER_PRESET_SRI}\" crossorigin=\"anonymous\"></script>\n"
        f"    <script>{_INIT_SCRIPT}</script>\n"
        "</body>\n"
        "</html>\n"
    )

    @staticmethod
    def generate_swagger_ui_html(spec_dict: Dict[str, Any], output_filepath: str) -> str:
        """
        Write the Swagger UI page for spec_dict and return its path.
        """
        spec_json_str = _safe_json_for_html_script(spec_dict)
        html_content = SwaggerUIGenerator.SWAGGER_HTML_TEMPLATE.replace("__SPEC_JSON__", spec_json_str)

        os.makedirs(os.path.dirname(os.path.abspath(output_filepath)), exist_ok=True)
        with open(output_filepath, "w", encoding="utf-8") as f:
            f.write(html_content)

        return output_filepath
