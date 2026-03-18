from sqlalchemy import (
    create_engine, Column, Integer, String,
    DateTime, Boolean, ForeignKey
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime

Base = declarative_base()

class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    mac_address = Column(String(17), unique=True, nullable=False)
    ip_address = Column(String(15))
    username = Column(String(50), unique=True)
    password_hash = Column(String(128))
    is_authorized = Column(Boolean, default=False)
    is_online = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.now)

class ActivityLog(Base):
    __tablename__ = 'activity_logs'
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id'))
    url = Column(String(500))
    domain = Column(String(200))
    timestamp = Column(DateTime, default=datetime.now)
    bytes_transferred = Column(Integer)

class BlockedUser(Base):
    __tablename__ = 'blocked_users'
    id = Column(Integer, primary_key=True)
    mac_address = Column(String(17), unique=True)
    reason = Column(String(200))
    blocked_at = Column(DateTime, default=datetime.now)

# Database setup
engine = create_engine("sqlite:///network.db", echo=False)
Session = sessionmaker(bind=engine)
db_session = Session()

# Create tables if not exist
Base.metadata.create_all(engine)
