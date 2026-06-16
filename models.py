from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from cryptography.fernet import Fernet
import os, base64

db     = SQLAlchemy()
bcrypt = Bcrypt()

def get_fernet():
    key = os.getenv("ENCRYPTION_KEY")
    if not key:
        key = base64.urlsafe_b64encode(os.urandom(32)).decode()
        print(f"[WARN] No ENCRYPTION_KEY set. Generated: {key}")
    return Fernet(key.encode() if isinstance(key, str) else key)

class User(db.Model):
    __tablename__ = "users"
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(50), unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at    = db.Column(db.DateTime, default=db.func.now())
    is_active     = db.Column(db.Boolean, default=True)
    scans         = db.relationship("ScanHistory", backref="user", lazy=True)
    api_keys      = db.relationship("APIKey", backref="user", lazy=True, uselist=False)

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {"id": self.id, "username": self.username, "email": self.email,
                "created_at": str(self.created_at)}

class ScanHistory(db.Model):
    __tablename__ = "scan_history"
    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    target     = db.Column(db.String(255), nullable=False)
    scan_type  = db.Column(db.String(50), nullable=False)
    modules    = db.Column(db.String(255))
    result_json= db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=db.func.now())
    findings   = db.Column(db.Integer, default=0)

    def to_dict(self):
        return {"id": self.id, "target": self.target, "scan_type": self.scan_type,
                "modules": self.modules, "findings": self.findings,
                "created_at": str(self.created_at)}

class APIKey(db.Model):
    __tablename__ = "api_keys"
    id              = db.Column(db.Integer, primary_key=True)
    user_id         = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True)
    shodan_enc      = db.Column(db.Text)
    virustotal_enc  = db.Column(db.Text)
    hibp_enc        = db.Column(db.Text)
    updated_at      = db.Column(db.DateTime, default=db.func.now(), onupdate=db.func.now())

    def _encrypt(self, value):
        if not value: return None
        return get_fernet().encrypt(value.encode()).decode()

    def _decrypt(self, value):
        if not value: return ""
        try: return get_fernet().decrypt(value.encode()).decode()
        except: return ""

    def set_shodan(self, key):     self.shodan_enc     = self._encrypt(key)
    def set_virustotal(self, key): self.virustotal_enc = self._encrypt(key)
    def set_hibp(self, key):       self.hibp_enc       = self._encrypt(key)
    def get_shodan(self):          return self._decrypt(self.shodan_enc)
    def get_virustotal(self):      return self._decrypt(self.virustotal_enc)
    def get_hibp(self):            return self._decrypt(self.hibp_enc)
