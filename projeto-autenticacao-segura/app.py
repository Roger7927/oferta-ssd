# Importar Flask e módulos de segurança
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3 

app = Flask(__name__)
# CHAVE SECRETA: É necessária para o Flask gerenciar sessões (login)
app.secret_key = 'SEGREDO_MUITO_SEGURO' 

# Função para inicializar o banco de dados
def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # Cria a tabela de usuários com hash de senha
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        );
    ''')
    conn.commit()
    conn.close()

# Rota para Registrar um novo usuário
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        # Cria o hash seguro da senha
        password_hash = generate_password_hash(password)

        try:
            conn = sqlite3.connect('users.db')
            cursor = conn.cursor()
            cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", 
                           (username, password_hash))
            conn.commit()
            conn.close()
            # Se sucesso, redireciona para o login
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            # Caso o usuário já exista
            return "Nome de usuário já existe!", 400 

    # Se for GET, renderiza o formulário de registro
    return render_template('register.html')


# Rota para logar o usuário
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        # Busca o hash de senha no DB
        cursor.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
        result = cursor.fetchone()
        conn.close()

        if result and check_password_hash(result[0], password):
            # Login bem-sucedido: Salva o usuário na sessão
            session['logged_in'] = True
            session['username'] = username
            return redirect(url_for('dashboard'))
        else:
            # Login falhou
            return render_template('login.html', erro='Usuário ou senha incorretos.')
    
    # Se for GET, renderiza o formulário de login
    return render_template('login.html')

# Rota Protegida (Dashboard)
@app.route('/dashboard')
def dashboard():
    # Verifica se o usuário está na sessão (logado)
    if 'username' in session:
        return render_template('dashboard.html', username=session['username'])
    # Se não estiver logado, redireciona para o login
    return redirect(url_for('login'))


# Rota de Logout
@app.route('/logout')
def logout():
    # Remove o usuário da sessão de forma segura
    session.pop('username', None)
    return redirect(url_for('login'))


# Bloco de Execução do Servidor (Corrigido)
if __name__ == '__main__':
    # Inicializa o banco de dados antes de rodar o app
    init_db()
    # Roda o servidor Flask
    app.run(debug=True)