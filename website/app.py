# secure_notes_all_in_one_v2.py
# 📝 Secure Notes / Secret Diary
# Developed by Noor Shaikh

import streamlit as st
import sqlite3
from cryptography.fernet import Fernet
import bcrypt
from datetime import datetime

# ------------------ DATABASE SETUP ------------------
conn = sqlite3.connect('secure_notes_v2.db', check_same_thread=False)
c = conn.cursor()

# Users table
c.execute('''
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    fernet_key TEXT NOT NULL
)
''')

# Notes table
c.execute('''
CREATE TABLE IF NOT EXISTS notes(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    title TEXT NOT NULL,
    note TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
)
''')
conn.commit()

# ------------------ UTILITY FUNCTIONS ------------------
def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())

def check_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), hashed)

# ------------------ SESSION STATE ------------------
if "logged_in" not in st.session_state:
    st.session_state.logged_in = False
    st.session_state.user_id = None
    st.session_state.user_name = None
    st.session_state.fernet_key = None
    st.session_state.updated = False  # for rerun tracking

# ------------------ STREAMLIT UI ------------------
st.set_page_config(page_title="🔒 Secure Notes / Secret Diary", page_icon="📝", layout="wide")
st.title("📝 Secure Notes / Secret Diary")
st.markdown("💡 **Confidential notes that stay encrypted and safe forever!**")

# ------------------ SIDEBAR LOGIN / REGISTER ------------------
if not st.session_state.logged_in:
    menu = ["Login", "Register"]
    choice = st.sidebar.selectbox("Menu", menu)

    if choice == "Register":
        st.subheader("Create New Account 🆕")
        name = st.text_input("Name")
        email = st.text_input("Email")
        password = st.text_input("Password", type='password')
        if st.button("Register"):
            if name and email and password:
                fernet_key = Fernet.generate_key().decode()
                hashed_pw = hash_password(password)
                try:
                    c.execute("INSERT INTO users (name, email, password, fernet_key) VALUES (?, ?, ?, ?)", 
                              (name, email, hashed_pw, fernet_key))
                    conn.commit()
                    st.success("Account created successfully! ✅ Please login now.")
                except sqlite3.IntegrityError:
                    st.error("Email already exists. ❌")
            else:
                st.warning("Please fill all fields! ⚠️")

    elif choice == "Login":
        st.subheader("Login to Your Account 🔑")
        email = st.text_input("Email")
        password = st.text_input("Password", type='password')
        if st.button("Login"):
            c.execute("SELECT * FROM users WHERE email=?", (email,))
            user = c.fetchone()
            if user:
                user_id, user_name, user_email, user_hashed_pw, fernet_key = user
                if check_password(password, user_hashed_pw):
                    st.session_state.logged_in = True
                    st.session_state.user_id = user_id
                    st.session_state.user_name = user_name
                    st.session_state.fernet_key = fernet_key.encode()
                    st.success(f"Welcome {user_name}! 👋")
                    st.session_state.updated = not st.session_state.updated  # triggers natural rerun
                else:
                    st.error("Incorrect password ❌")
            else:
                st.error("User not found ❌")

# ------------------ NOTES APP ------------------
if st.session_state.logged_in:
    st.subheader(f"Welcome {st.session_state.user_name} 📝")
    
    # Input new note
    st.markdown("### ➕ Create New Note")
    note_title = st.text_input("Note Title", key="new_title")
    note_content = st.text_area("Your Note Content", key="new_content")
    
    if st.button("Save Note"):
        if note_title and note_content:
            fernet = Fernet(st.session_state.fernet_key)
            encrypted_note = fernet.encrypt(note_content.encode())
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            c.execute("INSERT INTO notes (user_id, title, note, timestamp) VALUES (?, ?, ?, ?)", 
                      (st.session_state.user_id, note_title, encrypted_note, timestamp))
            conn.commit()
            st.success("Note saved securely! 🔒")
            st.session_state.updated = not st.session_state.updated  # triggers rerun

    # View existing notes
    st.markdown("### 👀 Your Notes")
    c.execute("SELECT id, title, note, timestamp FROM notes WHERE user_id=?", (st.session_state.user_id,))
    notes = c.fetchall()
    
    for note_id, title, encrypted_note, timestamp in notes:
        with st.expander(f"{title} 🗓️ {timestamp}"):
            fernet = Fernet(st.session_state.fernet_key)
            try:
                decrypted_note = fernet.decrypt(encrypted_note).decode()
            except:
                decrypted_note = "Encrypted – unable to decrypt 🔒"
            st.text_area("Note Content", decrypted_note, height=150, key=f"note_{note_id}")
            
            col1, col2 = st.columns(2)
            with col1:
                if st.button(f"Delete Note {note_id}"):
                    c.execute("DELETE FROM notes WHERE id=?", (note_id,))
                    conn.commit()
                    st.warning("Note deleted ❌")
                    st.session_state.updated = not st.session_state.updated  # triggers rerun
            with col2:
                if st.button(f"Edit Note {note_id}"):
                    st.session_state.edit_note_id = note_id
                    st.session_state.edit_note_title = title
                    st.session_state.edit_note_content = decrypted_note
                    st.session_state.updated = not st.session_state.updated  # triggers rerun

    # Edit note section
    if "edit_note_id" in st.session_state:
        st.markdown("### ✏️ Edit Note")
        edit_title = st.text_input("Edit Title", st.session_state.edit_note_title, key="edit_title")
        edit_content = st.text_area("Edit Content", st.session_state.edit_note_content, key="edit_content")
        if st.button("Update Note"):
            fernet = Fernet(st.session_state.fernet_key)
            encrypted_edit = fernet.encrypt(edit_content.encode())
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            c.execute("UPDATE notes SET title=?, note=?, timestamp=? WHERE id=?", 
                      (edit_title, encrypted_edit, timestamp, st.session_state.edit_note_id))
            conn.commit()
            st.success("Note updated successfully! ✅")
            del st.session_state.edit_note_id
            del st.session_state.edit_note_title
            del st.session_state.edit_note_content
            st.session_state.updated = not st.session_state.updated  # triggers rerun

    # Logout button
    if st.button("Logout 🔒"):
        st.session_state.logged_in = False
        st.session_state.user_id = None
        st.session_state.user_name = None
        st.session_state.fernet_key = None
        st.session_state.updated = not st.session_state.updated  # triggers rerun
