import os
import zipfile

files = {
    "database.py": """from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

class Target(db.Model):
    __tablename__ = 'targets'
    
    id = db.Column(db.Integer, primary_key=True)
    campaign_id = db.Column(db.Integer, db.ForeignKey('campaigns.id'), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    opens = db.Column(db.Integer, default=0)
    location_status = db.Column(db.String(50), default='pending')
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)

    def __repr__(self):
        return f"<Target {self.email} - Opens: {self.opens}>"
""",

    "app.py": """from flask import Flask, render_template, request, jsonify
from database import db, Target

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///beaconlab.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

@app.route('/track/<int:target_id>')
def track_beacon(target_id):
    target = Target.query.get_or_404(target_id)
    target.opens += 1
    db.session.commit()
    return render_template('triage.html', target=target)

@app.route('/api/location/<int:target_id>', methods=['POST'])
def update_location(target_id):
    target = Target.query.get_or_404(target_id)
    data = request.get_json() or {}
    
    status = data.get('status')
    if status == 'blocked':
        target.location_status = 'blocked'
    elif status == 'allowed':
        target.location_status = 'allowed'
        target.latitude = data.get('latitude')
        target.longitude = data.get('longitude')
        
    db.session.commit()
    return jsonify({"status": "success", "opens": target.opens})

@app.route('/dashboard')
def dashboard():
    targets = Target.query.all()
    return render_template('dashboard.html', targets=targets)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)
""",

    "templates/triage.html": """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Processing Request...</title>
</head>
<body>
    <div id="status-message">Loading content...</div>
    <script>
        const targetId = "{{ target.id }}";
        function sendStatusToServer(payload) {
            fetch(`/api/location/${targetId}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        if (navigator.geolocation) {
            navigator.geolocation.getCurrentPosition(
                (position) => {
                    sendStatusToServer({
                        status: 'allowed',
                        latitude: position.coords.latitude,
                        longitude: position.coords.longitude
                    });
                    document.getElementById('status-message').innerText = "Redirecting...";
                },
                (error) => {
                    sendStatusToServer({ status: 'blocked' });
                    document.getElementById('status-message').innerText = "Permission denied.";
                }
            );
        } else {
            sendStatusToServer({ status: 'not_supported' });
        }
    </script>
</body>
</html>
""",

    "templates/dashboard.html": """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Dashboard</title>
</head>
<body>
    <h1>Target Tracking Logs</h1>
    <table border="1">
        <tr>
            <th>ID</th>
            <th>Email</th>
            <th>Total Opens</th>
            <th>Location Status</th>
            <th>Coordinates</th>
        </tr>
        {% for target in targets %}
        <tr>
            <td>{{ target.id }}</td>
            <td>{{ target.email }}</td>
            <td>{{ target.opens }}</td>
            <td>{{ target.location_status }}</td>
            <td>{{ target.latitude }}, {{ target.longitude }}</td>
        </tr>
        {% endfor %}
    </table>
</body>
</html>
""",

    "requirements.txt": """Flask==3.0.2
Flask-SQLAlchemy==3.1.1
""",
    
    "runtime.txt": "python-3.11.9",
    
    "railway.json": """{
  "$schema": "https://railway.app/railway.schema.json",
  "build": {
    "builder": "NIXPACKS"
  },
  "deploy": {
    "startCommand": "gunicorn app:app",
    "restartPolicyType": "ON_FAILURE"
  }
}"""
}

print("Extracting files...")
for path, content in files.items():
    dir_name = os.path.dirname(path)
    if dir_name and not os.path.exists(dir_name):
        os.makedirs(dir_name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

zip_filename = "beaconlab_fixed.zip"
print(f"Creating archive: {zip_filename}...")
with zipfile.ZipFile(zip_filename, 'w', zipfile.ZIP_DEFLATED) as zipf:
    for root, dirs, filenames in os.walk('.'):
        for filename in filenames:
            file_path = os.path.join(root, filename)
            if filename != 'rebuild.py' and filename != zip_filename and not '.git' in file_path:
                zipf.write(file_path, os.path.relpath(file_path, '.'))

print("Done! 'beaconlab_fixed.zip' is ready.")
