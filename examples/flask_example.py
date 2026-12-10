"""Flask integration example for Upload Sentinel.

Shows how to validate file uploads in a Flask application
using Upload Sentinel's OWASP controls.
"""

from pathlib import Path

from flask import Flask, jsonify, request

from upload_sentinel import UploadSentinel
from upload_sentinel.sanitizers.filename import generate_filename

MAX_UPLOAD = 10 * 1024 * 1024  # keep in step with max_file_size below

app = Flask(__name__)
# Flask rejects bigger requests (413) before the upload is read into memory.
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD + 64 * 1024  # file plus multipart framing

# Configure sentinel from a policy file or programmatically
sentinel = UploadSentinel(
    allowed_extensions=[".pdf", ".png", ".jpg", ".jpeg", ".docx"],
    max_file_size="10MB",
    check_magic_bytes=True,
    sanitize_filename=True,
    check_content=True,
)

# Or load from a policy file:
# sentinel = UploadSentinel.from_policy("upload-sentinel.yaml")

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)


@app.route("/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "No filename"}), 400

    # Validate using Upload Sentinel
    data = file.read()
    result = sentinel.validate_bytes(
        data=data,
        filename=file.filename,
        content_type=file.content_type,
    )

    if not result.passed:
        return jsonify(
            {
                "error": "File validation failed",
                "findings": [
                    {
                        "check": f.check,
                        "severity": f.severity.value,
                        "message": f.message,
                    }
                    for f in result.failed_checks
                ],
            }
        ), 422

    # Generate a safe filename (OWASP recommendation)
    safe_name = generate_filename(file.filename)
    save_path = UPLOAD_DIR / safe_name

    # Store exactly the bytes that were validated
    save_path.write_bytes(data)

    return jsonify(
        {
            "message": "File uploaded successfully",
            "filename": safe_name,
            "original_filename": file.filename,
            "score": result.score,
        }
    ), 201


if __name__ == "__main__":
    # Never run with debug=True where others can reach it: the debugger runs arbitrary code.
    app.run()
