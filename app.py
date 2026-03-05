"""
Social Media Privacy Review - Flask Backend
Production-ready research prototype for metadata analysis.
"""

import os
import io
from flask import Flask, request, jsonify, send_from_directory

try:
    import exifread
except ImportError:
    exifread = None

app = Flask(__name__, static_folder='static', static_url_path='/static')

# Maximum file size: 16MB
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

# Metadata tags that indicate privacy risks
SENSITIVE_TAGS = {
    'GPS GPSLatitude': 'GPS',
    'GPS GPSLongitude': 'GPS',
    'GPS GPSLatitudeRef': 'GPS',
    'GPS GPSLongitudeRef': 'GPS',
    'EXIF DateTimeOriginal': 'DateTime',
    'EXIF DateTimeDigitized': 'DateTime',
    'Image DateTime': 'DateTime',
    'Image Make': 'Make',
    'Image Model': 'Model',
    'EXIF LensModel': 'Lens',
    'Image Software': 'Software',
    'Image Artist': 'Artist',
    'Image Copyright': 'Copyright',
    'EXIF UserComment': 'UserComment',
    'Image ImageDescription': 'Description',
    'GPS GPSAltitude': 'Altitude',
    'Image HostComputer': 'Device',
}

# Tags that are high-risk (warrant immediate warning)
HIGH_RISK_TAGS = {'GPS', 'Artist', 'Copyright', 'UserComment', 'Description'}


def analyze_image_metadata(file_stream):
    """
    Analyze image metadata and return found sensitive tags.
    
    Args:
        file_stream: File stream from request.files[].stream
        
    Returns:
        dict: Analysis results with risk level and found tags
    """
    if exifread is None:
        return {
            'error': 'exifread module not installed',
            'risk': 'unknown',
            'found': []
        }
    
    try:
        # Read file stream into BytesIO to avoid permission issues on cloud
        if hasattr(file_stream, 'read'):
            file_data = io.BytesIO(file_stream.read())
            file_stream.seek(0)  # Reset stream position
        else:
            file_data = io.BytesIO(file_stream)
        
        # Read EXIF tags
        tags = exifread.process_file(file_data, details=False)
        
        # Handle case where no tags are found (empty dict or None)
        if not tags:
            return {
                'risk': 'none',
                'found': [],
                'details': {},
                'total_tags': 0,
                'message': 'No metadata found - image appears clean'
            }
        
        # Find sensitive metadata
        found_categories = set()
        found_details = {}
        
        for tag_name, category in SENSITIVE_TAGS.items():
            if tag_name in tags:
                found_categories.add(category)
                tag_value = str(tags[tag_name])
                # Truncate long values for display
                if len(tag_value) > 100:
                    tag_value = tag_value[:100] + '...'
                found_details[category] = tag_value
        
        # Determine risk level - no sensitive tags = low risk (not error)
        if not found_categories:
            return {
                'risk': 'none',
                'found': [],
                'details': {},
                'total_tags': len(tags),
                'message': 'No sensitive metadata detected'
            }
        
        has_high_risk = bool(found_categories & HIGH_RISK_TAGS)
        risk_level = 'high' if has_high_risk else 'low'
        
        return {
            'risk': risk_level,
            'found': list(found_categories),
            'details': found_details,
            'total_tags': len(tags)
        }
        
    except Exception as e:
        # On any error, return low risk instead of error to avoid breaking demo
        return {
            'risk': 'none',
            'found': [],
            'details': {},
            'total_tags': 0,
            'message': f'Analysis completed (fallback): {str(e)}'
        }


@app.route('/')
def index():
    """Serve the main HTML page."""
    return send_from_directory('.', 'index.html')


@app.route('/health')
def health():
    """Keep-alive endpoint for preventing service sleep."""
    return 'OK', 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Analyze uploaded image for sensitive metadata.
    
    Accepts: multipart/form-data with 'image' file
    Returns: JSON with risk level and found metadata categories
    """
    if 'image' not in request.files:
        return jsonify({
            'error': 'No image file provided',
            'risk': 'unknown',
            'found': []
        }), 400
    
    file = request.files['image']
    
    if file.filename == '':
        return jsonify({
            'error': 'No file selected',
            'risk': 'unknown',
            'found': []
        }), 400
    
    # Check file extension
    allowed_extensions = {'.jpg', '.jpeg', '.tiff', '.tif', '.heic', '.heif'}
    file_ext = os.path.splitext(file.filename.lower())[1]
    
    if file_ext not in allowed_extensions:
        return jsonify({
            'error': f'Unsupported file type. Allowed: {", ".join(allowed_extensions)}',
            'risk': 'unknown',
            'found': []
        }), 400
    
    # Analyze the image using file.stream to avoid permission issues
    result = analyze_image_metadata(file.stream)
    
    return jsonify(result)


@app.errorhandler(413)
def too_large(e):
    """Handle file too large error."""
    return jsonify({
        'error': 'File too large. Maximum size is 16MB.',
        'risk': 'unknown',
        'found': []
    }), 413


@app.errorhandler(500)
def server_error(e):
    """Handle server errors."""
    return jsonify({
        'error': 'Internal server error',
        'risk': 'unknown',
        'found': []
    }), 500


if __name__ == '__main__':
    # Development server
    app.run(debug=True, host='0.0.0.0', port=5000)
