from flask import Flask, request, send_file
import os

app = Flask(__name__)

# Create uploads folder if it doesn't exist
UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

@app.route('/')
def index():
    # Serve the HTML file
    return send_file('C:\\Users\\lostadmin\\Desktop\\7S\\securesoftwaredesignlab\\Lab 6\\Flask\\templates\\downloadclips.html')

@app.route('/upload', methods=['POST'])
def upload():
    try:
        files = request.files.getlist('files')
        
        if not files:
            return 'No files uploaded', 400
        
        for file in files:
            if file and file.filename:
                # Save file to uploads folder
                filepath = os.path.join(UPLOAD_FOLDER, file.filename)
                file.save(filepath)
                print(f"Saved: {file.filename}")
        
        return 'OK', 200
    
    except Exception as e:
        print(f"Error: {e}")
        return 'Upload failed', 500

if __name__ == '__main__':
    # Run on all network interfaces so iPhone can access it
    app.run(host='0.0.0.0', port=5000, debug=True)