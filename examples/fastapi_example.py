"""FastAPI integration example for Upload Sentinel.

Shows how to validate file uploads in a FastAPI application
using Upload Sentinel's OWASP controls.
"""

from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from upload_sentinel import UploadSentinel
from upload_sentinel.sanitizers.filename import generate_filename

app = FastAPI(title="Upload API with OWASP Validation")

sentinel = UploadSentinel.from_policy("upload-sentinel.yaml")

MAX_UPLOAD = 10 * 1024 * 1024  # keep in step with file_size.max in the policy

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)


@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):  # noqa: B008 - FastAPI style
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")

    # Read at most one byte more than the limit, so a huge upload is never held in memory
    content = await file.read(MAX_UPLOAD + 1)
    if len(content) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="File too large")

    # Validate against OWASP controls (CPU work, so off the event loop)
    result = await run_in_threadpool(
        sentinel.validate_bytes, content, file.filename, file.content_type
    )

    if not result.passed:
        return JSONResponse(
            status_code=422,
            content={
                "error": "File validation failed",
                "score": result.score,
                "findings": [
                    {
                        "check": f.check,
                        "severity": f.severity.value,
                        "message": f.message,
                    }
                    for f in result.failed_checks
                ],
            },
        )

    # Save with a generated safe filename
    safe_name = generate_filename(file.filename)
    save_path = UPLOAD_DIR / safe_name
    save_path.write_bytes(content)

    return {
        "message": "File uploaded successfully",
        "filename": safe_name,
        "original_filename": file.filename,
        "score": result.score,
    }
