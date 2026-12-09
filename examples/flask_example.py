"""Flask integration example for Upload Sentinel.

Shows how to validate file uploads in a Flask application
using Upload Sentinel's OWASP controls.
"""

from pathlib import Path

from flask import Flask, jsonify, request

from upload_sentinel import UploadSentinel
from upload_sentinel.sanitizers.filename import generate_filename

app = Flask(__name__)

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
    result = sentinel.validate_bytes(
        data=file.read(),
        filename=file.filename,
        content_type=file.content_type,
    )

    if not result.passed:
        return jsonify({
            "error": "File validation failed",
            "findings": [
                {
                    "check": f.check,
                    "severity": f.severity.value,
                    "message": f.message,
                }
                for f in result.failed_checks
            ],
        }), 422

    # Generate a safe filename (OWASP recommendation)
    safe_name = generate_filename(file.filename)
    save_path = UPLOAD_DIR / safe_name

    # Reset file pointer and save
    file.seek(0)
    file.save(save_path)

    return jsonify({
        "message": "File uploaded successfully",
        "filename": safe_name,
        "original_filename": file.filename,
        "score": result.score,
    }), 201


if __name__ == "__main__":
    app.run(debug=True)
