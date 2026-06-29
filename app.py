import os
import tempfile
from flask import Flask, render_template, jsonify, request

from analyzer import analyze

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-secret-key')

# Cap uploads at 10 MB. Flask rejects larger requests at the WSGI layer
# (raises RequestEntityTooLarge) before they hit our parser.
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {'log', 'txt'}


def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/stats')
def stats():
    return jsonify(analyze('logs/auth.log'))


@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    if not allowed_file(file.filename):
        return jsonify({'error': 'Only .log and .txt files are allowed'}), 400

    with tempfile.NamedTemporaryFile(delete=False, suffix='.log') as tmp:
        file.save(tmp.name)
        tmp_path = tmp.name

    try:
        results = analyze(tmp_path)
    except Exception as e:
        return jsonify({'error': f'Failed to parse log: {str(e)}'}), 500
    finally:
        os.unlink(tmp_path)

    return jsonify(results)


@app.errorhandler(413)
def too_large(_):
    return jsonify({'error': 'File exceeds 10 MB limit'}), 413


if __name__ == '__main__':
    app.run(debug=True)
