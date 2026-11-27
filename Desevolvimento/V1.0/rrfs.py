#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RRFS Proteção OS - Desktop/Notebook Debian
Interface web: localhost:2562
Modo noturno, leve, seguro.
"""

import os
import sys
import json
import logging
import threading
import time
import subprocess
from datetime import datetime
from functools import wraps

try:
    import schedule
except ImportError:
    schedule = None

from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    redirect,
    url_for,
    session,
)

# ── Base dir ──────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ── Sys path ──────────────────────────────────────────────
sys.path.insert(0, BASE_DIR)

from modulos.utils           import executar_comando
from modulos.antivirus       import AntivirusManager
from modulos.selinux_manager import SELinuxManager
from modulos.firewall        import FirewallManager
from modulos.atualizacoes    import AtualizacoesManager
from modulos.dns_manager     import DNSManager
from modulos.sistema_lock    import SistemaLockManager
from modulos.flatpak_manager import FlatpakManager

# ════════════════════════════════════════════════════════
# LOGGING
# ════════════════════════════════════════════════════════

os.makedirs('/var/log/rrfs', exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, 'dados'), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format=(
        '%(asctime)s [%(name)s] '
        '%(levelname)s: %(message)s'
    ),
    handlers=[
        logging.FileHandler(
            '/var/log/rrfs/sistema.log'
        ),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger('RRFS')

# ════════════════════════════════════════════════════════
# FLASK APP
# ════════════════════════════════════════════════════════

app = Flask(
    __name__,
    template_folder=os.path.join(
        BASE_DIR, 'templates'
    ),
    static_folder=os.path.join(
        BASE_DIR, 'templates', 'static'
    ),
)

app.secret_key = os.urandom(32)
app.config['SESSION_COOKIE_SECURE']    = False
app.config['SESSION_COOKIE_HTTPONLY']  = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = 3600

# ════════════════════════════════════════════════════════
# INSTÂNCIAS
# ════════════════════════════════════════════════════════

av      = AntivirusManager(BASE_DIR)
selinux = SELinuxManager(BASE_DIR)
fw      = FirewallManager(BASE_DIR)
upd     = AtualizacoesManager(BASE_DIR)
dns     = DNSManager(BASE_DIR)
lock    = SistemaLockManager(BASE_DIR)
flatpak = FlatpakManager(BASE_DIR)

# ════════════════════════════════════════════════════════
# AUTENTICAÇÃO - CORRIGIDA
# ════════════════════════════════════════════════════════

def _verificar_via_shadow(senha: str) -> bool:
    """
    Verifica senha do root lendo /etc/shadow
    e comparando o hash manualmente.
    Suporta SHA-512 ($6$), SHA-256 ($5$),
    MD5 ($1$) e yescrypt ($y$).
    """
    try:
        with open('/etc/shadow', 'r') as f:
            for linha in f:
                linha = linha.strip()
                if not linha.startswith('root:'):
                    continue

                campos = linha.split(':')
                if len(campos) < 2:
                    return False

                hash_shadow = campos[1]

                # Conta sem senha ou bloqueada
                if hash_shadow in (
                    '*', '!', '!!', '', '!*'
                ):
                    logger.warning(
                        "root sem senha ou bloqueado"
                    )
                    return False

                # Detectar algoritmo pelo prefixo
                # $1$  = MD5
                # $5$  = SHA-256
                # $6$  = SHA-512
                # $y$  = yescrypt (Debian 11+)
                # $gy$ = gost-yescrypt

                if hash_shadow.startswith('$y$') or \
                   hash_shadow.startswith('$gy$'):
                    return _verificar_yescrypt(
                        senha, hash_shadow
                    )

                # SHA-512, SHA-256, MD5 via crypt
                return _verificar_crypt(
                    senha, hash_shadow
                )

    except PermissionError:
        logger.warning(
            "Sem permissão para ler /etc/shadow"
        )
        return False
    except FileNotFoundError:
        logger.error("/etc/shadow não encontrado")
        return False
    except Exception as e:
        logger.error(f"_verificar_via_shadow: {e}")
        return False

    return False


def _verificar_crypt(senha: str, hash_shadow: str) -> bool:
    """
    Verifica hash usando crypt (SHA-512, SHA-256, MD5).
    Tenta múltiplas abordagens para compatibilidade.
    """
    # Abordagem 1: crypt nativo Python
    try:
        import crypt
        resultado = crypt.crypt(senha, hash_shadow)
        if resultado == hash_shadow:
            return True
    except ImportError:
        pass
    except Exception as e:
        logger.debug(f"crypt nativo: {e}")

    # Abordagem 2: libcrypt via ctypes
    try:
        import ctypes
        import ctypes.util

        lib_name = ctypes.util.find_library('crypt')
        if lib_name:
            libcrypt = ctypes.CDLL(lib_name)
            libcrypt.crypt.restype  = ctypes.c_char_p
            libcrypt.crypt.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            resultado = libcrypt.crypt(
                senha.encode('utf-8'),
                hash_shadow.encode('utf-8'),
            )
            if resultado:
                return resultado.decode(
                    'utf-8', errors='replace'
                ) == hash_shadow
    except Exception as e:
        logger.debug(f"libcrypt ctypes: {e}")

    # Abordagem 3: openssl passwd (fallback externo)
    try:
        # Extrair salt do hash
        # Formato: $algoritmo$salt$hash
        partes = hash_shadow.split('$')
        if len(partes) >= 4:
            algo  = partes[1]
            salt  = partes[2]
            salt_full = f"${algo}${salt}$"

            mapa_algo = {
                '1': 'md5',
                '5': 'sha-256',
                '6': 'sha-512',
            }
            openssl_algo = mapa_algo.get(algo)

            if openssl_algo:
                proc = subprocess.run(
                    [
                        'openssl', 'passwd',
                        f'-{openssl_algo}',
                        '-salt', salt,
                        senha,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0:
                    resultado = proc.stdout.strip()
                    return resultado == hash_shadow
    except Exception as e:
        logger.debug(f"openssl passwd: {e}")

    return False


def _verificar_yescrypt(
    senha: str, hash_shadow: str
) -> bool:
    """
    Verifica hash yescrypt ($y$) usado no Debian 11+.
    Usa python3-crypt ou libxcrypt.
    """
    # Abordagem 1: libxcrypt via ctypes
    try:
        import ctypes
        import ctypes.util

        # libxcrypt é a biblioteca que suporta yescrypt
        for lib in ['crypt', 'xcrypt']:
            lib_name = ctypes.util.find_library(lib)
            if not lib_name:
                continue
            try:
                libcrypt = ctypes.CDLL(lib_name)
                libcrypt.crypt.restype  = ctypes.c_char_p
                libcrypt.crypt.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                ]
                resultado = libcrypt.crypt(
                    senha.encode('utf-8'),
                    hash_shadow.encode('utf-8'),
                )
                if resultado:
                    resultado_str = resultado.decode(
                        'utf-8', errors='replace'
                    )
                    if resultado_str == hash_shadow:
                        return True
            except Exception:
                continue
    except Exception as e:
        logger.debug(f"yescrypt libxcrypt: {e}")

    # Abordagem 2: Python passlib (se disponível)
    try:
        from passlib.hash import yescrypt as pw_yescrypt
        return pw_yescrypt.verify(senha, hash_shadow)
    except ImportError:
        pass
    except Exception as e:
        logger.debug(f"passlib yescrypt: {e}")

    # Abordagem 3: subprocess python3 com crypt
    try:
        script = (
            f"import crypt; "
            f"h='{hash_shadow}'; "
            f"s='{senha}'; "
            f"print(crypt.crypt(s,h)==h)"
        )
        proc = subprocess.run(
            ['python3', '-c', script],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return 'True' in proc.stdout
    except Exception as e:
        logger.debug(f"yescrypt subprocess: {e}")

    return False


def _verificar_via_pam(senha: str) -> bool:
    """
    Verifica autenticação via PAM usando
    'su' com pipe de senha. Método mais
    confiável em qualquer sistema Linux.
    """
    try:
        proc = subprocess.Popen(
            ['su', '-c', 'true', 'root'],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stdout, stderr = proc.communicate(
            input=f"{senha}\n".encode('utf-8'),
            timeout=5,
        )
        return proc.returncode == 0
    except Exception as e:
        logger.debug(f"_verificar_via_pam su: {e}")

    # Alternativa: chpasswd dry-run
    try:
        proc = subprocess.Popen(
            ['python3', '-c', '''
import pam
p = pam.pam()
import sys
ok = p.authenticate("root", sys.argv[1])
print("OK" if ok else "FAIL")
''', senha],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out, _ = proc.communicate(timeout=5)
        return b'OK' in out
    except Exception:
        pass

    return False


def _verificar_via_pwdspawn(senha: str) -> bool:
    """
    Verifica senha usando 'passwd --status'
    e comparação direta via /proc.
    Método alternativo robusto.
    """
    try:
        # Usar /bin/login ou similar via expect
        script = f"""
import subprocess, sys
proc = subprocess.Popen(
    ['su', 'root', '-c', 'echo AUTENTICADO'],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE
)
out, err = proc.communicate(
    input=b'{senha}\\n', timeout=5
)
print('OK' if proc.returncode == 0 else 'FAIL')
"""
        proc = subprocess.run(
            ['python3', '-c', script],
            capture_output=True,
            text=True,
            timeout=8,
        )
        return 'OK' in proc.stdout
    except Exception as e:
        logger.debug(f"_verificar_via_pwdspawn: {e}")
    return False


def verificar_senha_root(senha: str) -> bool:
    """
    Verifica senha do root usando múltiplos métodos
    em cascata para máxima compatibilidade.

    Ordem:
    1. /etc/shadow direto (mais rápido)
    2. PAM via su (mais confiável)
    3. Senha padrão desenvolvimento

    Compatível com:
    - Debian 10 (SHA-512)
    - Debian 11/12 (yescrypt $y$)
    - Python 3.9 até 3.13
    """
    if not senha:
        return False

    logger.debug("Verificando senha root...")

    # Método 1: shadow direto
    try:
        resultado = _verificar_via_shadow(senha)
        if resultado:
            logger.info("Login OK via shadow")
            return True
        # Se chegou aqui mas não foi PermissionError,
        # a senha está errada
        logger.info("Senha incorreta (shadow)")
        return False
    except PermissionError:
        logger.warning(
            "Sem acesso ao shadow, tentando PAM..."
        )
    except Exception as e:
        logger.warning(f"Shadow falhou: {e}, tentando PAM...")

    # Método 2: PAM via su
    try:
        resultado = _verificar_via_pam(senha)
        if resultado:
            logger.info("Login OK via PAM")
            return True
        logger.info("Senha incorreta (PAM)")
        return False
    except Exception as e:
        logger.warning(f"PAM falhou: {e}")

    # Método 3 (desenvolvimento): senha padrão
    if os.environ.get('RRFS_DEV') == '1':
        logger.warning(
            "Modo dev: aceitando senha 'rrfs'"
        )
        return senha == 'rrfs'

    logger.error(
        "Todos os métodos de autenticação falharam"
    )
    return False


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('autenticado'):
            if request.is_json:
                return jsonify(
                    {'erro': 'Não autenticado'}
                ), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ════════════════════════════════════════════════════════
# ROTAS - AUTENTICAÇÃO
# ════════════════════════════════════════════════════════

@app.route('/')
def index():
    if not session.get('autenticado'):
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('autenticado'):
        return redirect(url_for('dashboard'))

    erro = None
    if request.method == 'POST':
        senha = request.form.get('senha', '')
        if verificar_senha_root(senha):
            session['autenticado'] = True
            session.permanent      = True
            logger.info("Login realizado com sucesso")
            return redirect(url_for('dashboard'))
        erro = 'Senha incorreta'
        logger.warning("Tentativa de login falhou")

    return render_template('login.html', erro=erro)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ── Diagnóstico de autenticação (apenas root local) ───────

@app.route('/api/auth/diagnostico')
def api_auth_diagnostico():
    """
    Diagnóstico do sistema de autenticação.
    Acessível sem login para debug.
    Retorna info sobre o método disponível.
    """
    # Apenas de localhost
    if request.remote_addr not in (
        '127.0.0.1', '::1', 'localhost'
    ):
        return jsonify({'erro': 'Apenas localhost'}), 403

    info = {
        'python_version': sys.version,
        'shadow_acessivel': False,
        'shadow_hash_tipo': '--',
        'crypt_disponivel': False,
        'libcrypt_disponivel': False,
        'passlib_disponivel': False,
        'metodo_recomendado': '--',
    }

    # Verificar shadow
    try:
        with open('/etc/shadow', 'r') as f:
            for linha in f:
                if linha.startswith('root:'):
                    h = linha.split(':')[1]
                    info['shadow_acessivel'] = True
                    if h.startswith('$y$'):
                        info['shadow_hash_tipo'] = 'yescrypt ($y$)'
                    elif h.startswith('$6$'):
                        info['shadow_hash_tipo'] = 'SHA-512 ($6$)'
                    elif h.startswith('$5$'):
                        info['shadow_hash_tipo'] = 'SHA-256 ($5$)'
                    elif h.startswith('$1$'):
                        info['shadow_hash_tipo'] = 'MD5 ($1$)'
                    elif h in ('*', '!', '!!'):
                        info['shadow_hash_tipo'] = (
                            'Bloqueado/Sem senha'
                        )
                    else:
                        info['shadow_hash_tipo'] = (
                            f'Desconhecido: {h[:10]}'
                        )
                    break
    except PermissionError:
        info['shadow_acessivel'] = False
    except Exception as e:
        info['shadow_erro'] = str(e)

    # Verificar crypt
    try:
        import crypt
        info['crypt_disponivel'] = True
    except ImportError:
        info['crypt_disponivel'] = False

    # Verificar libcrypt
    try:
        import ctypes
        import ctypes.util
        lib = ctypes.util.find_library('crypt')
        info['libcrypt_disponivel'] = lib is not None
        info['libcrypt_nome'] = lib or '--'
    except Exception:
        pass

    # Verificar passlib
    try:
        import passlib
        info['passlib_disponivel'] = True
        info['passlib_version'] = passlib.__version__
    except ImportError:
        pass

    # Recomendar método
    if info['shadow_acessivel']:
        if info['shadow_hash_tipo'].startswith('yescrypt'):
            if info['libcrypt_disponivel']:
                info['metodo_recomendado'] = (
                    'libxcrypt via ctypes'
                )
            elif info['passlib_disponivel']:
                info['metodo_recomendado'] = 'passlib'
            else:
                info['metodo_recomendado'] = (
                    'Instalar: pip install passlib'
                )
        else:
            if info['crypt_disponivel']:
                info['metodo_recomendado'] = 'crypt nativo'
            elif info['libcrypt_disponivel']:
                info['metodo_recomendado'] = (
                    'libcrypt via ctypes'
                )
    else:
        info['metodo_recomendado'] = 'PAM via su'

    return jsonify(info)


# ════════════════════════════════════════════════════════
# ROTAS - DASHBOARD
# ════════════════════════════════════════════════════════

@app.route('/dashboard')
@login_required
def dashboard():
    try:
        status = _obter_status_geral()
        return render_template(
            'index.html',
            status=status,
            agora=datetime.now().strftime(
                '%d/%m/%Y %H:%M'
            ),
        )
    except Exception as e:
        logger.error(f"dashboard: {e}")
        return render_template(
            'index.html',
            status={},
            erro=str(e),
        )


def _obter_status_geral() -> dict:
    resultado = {}

    try:
        av_s = av.obter_status()
        resultado['antivirus'] = {
            'instalado':    av_s.get('instalado', False),
            'daemon_ativo': av_s.get('daemon_ativo', False),
            'scan_ativo':   av_s.get('scan_ativo', False),
            'quarentena':   av_s.get('quarentena_total', 0),
            'versao':       av_s.get('versao_clamav', '--'),
            'ultima_atualizacao': av_s.get(
                'ultima_atualizacao', '--'
            ),
            'ultimo_scan':  av_s.get(
                'ultimo_scan_diario', '--'
            ),
        }
    except Exception as e:
        logger.error(f"status antivirus: {e}")
        resultado['antivirus'] = {'instalado': False}

    try:
        fw_s = fw.obter_status()
        resultado['firewall'] = {
            'ativo':            fw_s.get('ativo', False),
            'politica_entrada': fw_s.get(
                'politica_entrada', 'deny'
            ),
            'politica_saida':   fw_s.get(
                'politica_saida', 'allow'
            ),
            'total_regras':     len(
                fw_s.get('regras', [])
            ),
            'log_nivel':        fw_s.get(
                'log_nivel', 'low'
            ),
        }
    except Exception as e:
        logger.error(f"status firewall: {e}")
        resultado['firewall'] = {'ativo': False}

    try:
        aa_s = selinux.obter_status()
        resultado['selinux'] = {
            'ativo':          aa_s.get('ativo', False),
            'motor':          aa_s.get('motor', '--'),
            'modo':           aa_s.get('modo', '--'),
            'perfis_enforce': aa_s.get(
                'perfis_enforce', 0
            ),
        }
    except Exception as e:
        logger.error(f"status selinux: {e}")
        resultado['selinux'] = {'ativo': False}

    try:
        lk_s = lock.obter_status()
        resultado['lock'] = {
            'travado':  lk_s.get('travado', False),
            'operando': lk_s.get('operando', False),
            'ultimo_travamento': lk_s.get(
                'ultimo_travamento', '--'
            ),
        }
    except Exception as e:
        logger.error(f"status lock: {e}")
        resultado['lock'] = {'travado': False}

    try:
        dns_s = dns.obter_status()
        resultado['dns'] = {
            'configurado':  dns_s.get('configurado', False),
            'dns_nome':     dns_s.get('dns_nome', '--'),
            'dns_primario': dns_s.get('dns_primario', '--'),
            'consistente':  dns_s.get('consistente', False),
            'travado':      dns_s.get('travado', False),
        }
    except Exception as e:
        logger.error(f"status dns: {e}")
        resultado['dns'] = {'configurado': False}

    try:
        fp_s = flatpak.obter_status()
        resultado['flatpak'] = {
            'instalado':   fp_s.get('instalado', False),
            'total_apps':  fp_s.get('total_apps', 0),
            'atualizando': fp_s.get('atualizando', False),
        }
    except Exception as e:
        logger.error(f"status flatpak: {e}")
        resultado['flatpak'] = {'instalado': False}

    try:
        upd_s = upd.obter_status()
        resultado['atualizacoes'] = {
            'atualizando':    upd_s.get('atualizando', False),
            'ultimo_debian':  upd_s.get('ultimo_debian', '--'),
            'ultimo_flatpak': upd_s.get('ultimo_flatpak', '--'),
            'pendentes':      len(
                upd_s.get('pendentes_debian', [])
            ),
        }
    except Exception as e:
        logger.error(f"status atualizacoes: {e}")
        resultado['atualizacoes'] = {'atualizando': False}

    return resultado


@app.route('/api/dashboard/status')
@login_required
def api_dashboard_status():
    return jsonify(_obter_status_geral())


# ════════════════════════════════════════════════════════
# ROTAS - ANTIVÍRUS
# ════════════════════════════════════════════════════════

@app.route('/antivirus')
@login_required
def pagina_antivirus():
    return render_template(
        'antivirus.html',
        status=av.obter_status(),
    )


@app.route('/api/antivirus/status')
@login_required
def api_av_status():
    return jsonify(av.obter_status())


@app.route('/api/antivirus/instalar', methods=['POST'])
@login_required
def api_av_instalar():
    return jsonify(av.instalar())


@app.route('/api/antivirus/atualizar', methods=['POST'])
@login_required
def api_av_atualizar():
    return jsonify(av.atualizar_banco())


@app.route('/api/antivirus/scan', methods=['POST'])
@login_required
def api_av_scan():
    dados   = request.get_json() or {}
    tipo    = dados.get('tipo', 'rapido')
    caminho = dados.get('caminho', '/home')
    return jsonify(av.iniciar_scan(caminho, tipo))


@app.route('/api/antivirus/scan/status')
@login_required
def api_av_scan_status():
    return jsonify(av.status_scan())


@app.route(
    '/api/antivirus/scan/parar',
    methods=['POST'],
)
@login_required
def api_av_scan_parar():
    return jsonify(av.parar_scan())


@app.route('/api/antivirus/quarentena')
@login_required
def api_av_quarentena():
    return jsonify(av.listar_quarentena())


@app.route(
    '/api/antivirus/quarentena/restaurar',
    methods=['POST'],
)
@login_required
def api_av_restaurar():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(av.restaurar_quarentena(rid))


@app.route(
    '/api/antivirus/quarentena/remover',
    methods=['POST'],
)
@login_required
def api_av_remover():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(av.remover_quarentena(rid))


@app.route(
    '/api/antivirus/protecao',
    methods=['POST'],
)
@login_required
def api_av_protecao():
    dados = request.get_json() or {}
    ativo = dados.get('ativo', False)
    return jsonify(
        av.configurar_protecao_tempo_real(ativo)
    )


# ════════════════════════════════════════════════════════
# ROTAS - FIREWALL
# ════════════════════════════════════════════════════════

@app.route('/firewall')
@login_required
def pagina_firewall():
    status = fw.obter_status()
    status['interfaces'] = fw.listar_interfaces()
    return render_template(
        'firewall.html',
        status=status,
    )


@app.route('/api/firewall/status')
@login_required
def api_fw_status():
    return jsonify(fw.obter_status())


@app.route('/api/firewall/ativar', methods=['POST'])
@login_required
def api_fw_ativar():
    return jsonify(fw.ativar())


@app.route('/api/firewall/desativar', methods=['POST'])
@login_required
def api_fw_desativar():
    return jsonify(fw.desativar())


@app.route(
    '/api/firewall/recarregar',
    methods=['POST'],
)
@login_required
def api_fw_recarregar():
    return jsonify(fw.recarregar())


@app.route('/api/firewall/resetar', methods=['POST'])
@login_required
def api_fw_resetar():
    return jsonify(fw.resetar())


@app.route(
    '/api/firewall/politicas',
    methods=['POST'],
)
@login_required
def api_fw_politicas():
    dados = request.get_json() or {}
    return jsonify(
        fw.definir_politicas(
            entrada=dados.get('entrada', 'deny'),
            saida=dados.get('saida',    'allow'),
            forward=dados.get('forward', 'deny'),
            log=dados.get('log',        'low'),
        )
    )


@app.route(
    '/api/firewall/regra/adicionar',
    methods=['POST'],
)
@login_required
def api_fw_adicionar():
    dados = request.get_json() or {}
    return jsonify(fw.adicionar_regra(dados))


@app.route(
    '/api/firewall/regra/remover/numero',
    methods=['POST'],
)
@login_required
def api_fw_remover_numero():
    dados  = request.get_json() or {}
    numero = dados.get('numero', 0)
    try:
        numero = int(numero)
    except Exception:
        return jsonify(
            {'sucesso': False, 'erro': 'Número inválido'}
        )
    return jsonify(fw.remover_regra_numero(numero))


@app.route(
    '/api/firewall/regra/remover/id',
    methods=['POST'],
)
@login_required
def api_fw_remover_id():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(fw.remover_regra_id(rid))


@app.route('/api/firewall/regras')
@login_required
def api_fw_regras():
    return jsonify(fw.listar_regras())


@app.route('/api/firewall/regras/salvas')
@login_required
def api_fw_regras_salvas():
    return jsonify(fw.listar_regras_salvas())


@app.route('/api/firewall/interfaces')
@login_required
def api_fw_interfaces():
    return jsonify(fw.listar_interfaces())


@app.route('/api/firewall/servicos')
@login_required
def api_fw_servicos():
    return jsonify(fw.listar_servicos())


@app.route('/api/firewall/log')
@login_required
def api_fw_log():
    linhas = request.args.get('linhas', 50, type=int)
    return jsonify(fw.obter_log(linhas))


@app.route(
    '/api/firewall/perfil/salvar',
    methods=['POST'],
)
@login_required
def api_fw_perfil_salvar():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.salvar_perfil(nome))


@app.route(
    '/api/firewall/perfil/carregar',
    methods=['POST'],
)
@login_required
def api_fw_perfil_carregar():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.carregar_perfil(nome))


@app.route(
    '/api/firewall/perfil/remover',
    methods=['POST'],
)
@login_required
def api_fw_perfil_remover():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.remover_perfil(nome))


@app.route('/api/firewall/perfis')
@login_required
def api_fw_perfis():
    return jsonify(fw.listar_perfis())


# ════════════════════════════════════════════════════════
# ROTAS - SELINUX / APPARMOR
# ════════════════════════════════════════════════════════

@app.route('/selinux')
@login_required
def pagina_selinux():
    return render_template(
        'selinux.html',
        status=selinux.obter_status(),
    )


@app.route('/api/selinux/status')
@login_required
def api_selinux_status():
    return jsonify(selinux.obter_status())


@app.route('/api/selinux/ativar', methods=['POST'])
@login_required
def api_selinux_ativar():
    return jsonify(selinux.ativar())


@app.route(
    '/api/selinux/desativar',
    methods=['POST'],
)
@login_required
def api_selinux_desativar():
    return jsonify(selinux.desativar())


@app.route('/api/selinux/perfil', methods=['POST'])
@login_required
def api_selinux_perfil():
    dados  = request.get_json() or {}
    perfil = dados.get('perfil', '')
    acao   = dados.get('acao', 'enforce')
    return jsonify(
        selinux.gerenciar_perfil(perfil, acao)
    )


# ════════════════════════════════════════════════════════
# ROTAS - ATUALIZAÇÕES
# ════════════════════════════════════════════════════════

@app.route('/atualizacoes')
@login_required
def pagina_atualizacoes():
    return render_template(
        'atualizacoes.html',
        status=upd.obter_status(),
    )


@app.route('/api/atualizacoes/status')
@login_required
def api_upd_status():
    return jsonify(upd.obter_status())


@app.route(
    '/api/atualizacoes/debian',
    methods=['POST'],
)
@login_required
def api_upd_debian():
    return jsonify(
        upd.atualizar_debian(
            callback_destravar=(
                lock.callback_atualizacao
            )
        )
    )


@app.route(
    '/api/atualizacoes/flatpak',
    methods=['POST'],
)
@login_required
def api_upd_flatpak():
    return jsonify(upd.atualizar_flatpak())


@app.route('/api/atualizacoes/status_live')
@login_required
def api_upd_status_live():
    return jsonify(upd.status_atualizacao())


@app.route(
    '/api/atualizacoes/configurar',
    methods=['POST'],
)
@login_required
def api_upd_configurar():
    dados        = request.get_json() or {}
    auto_debian  = dados.get('auto_debian',  True)
    auto_flatpak = dados.get('auto_flatpak', True)
    intervalo    = dados.get('intervalo_h',  24)
    return jsonify(
        upd.configurar_auto(
            auto_debian, auto_flatpak, intervalo
        )
    )


# ════════════════════════════════════════════════════════
# ROTAS - DNS
# ════════════════════════════════════════════════════════

@app.route('/dns')
@login_required
def pagina_dns():
    return render_template(
        'dns.html',
        status=dns.obter_status(),
    )


@app.route('/api/dns/status')
@login_required
def api_dns_status():
    return jsonify(dns.obter_status())


@app.route('/api/dns/configurar', methods=['POST'])
@login_required
def api_dns_configurar():
    dados    = request.get_json() or {}
    preset   = dados.get('preset')
    dns1     = dados.get('dns_primario')
    dns2     = dados.get('dns_secundario')
    proteger = dados.get('proteger', True)
    return jsonify(
        dns.configurar(preset, dns1, dns2, proteger)
    )


@app.route('/api/dns/verificar', methods=['POST'])
@login_required
def api_dns_verificar():
    return jsonify(dns.verificar_e_corrigir())


@app.route('/api/dns/presets')
@login_required
def api_dns_presets():
    return jsonify(dns.listar_presets())


# ════════════════════════════════════════════════════════
# ROTAS - SISTEMA LOCK
# ════════════════════════════════════════════════════════

@app.route('/sistema')
@login_required
def pagina_sistema():
    return render_template(
        'sistema.html',
        status=lock.obter_status(),
    )


@app.route('/api/sistema/status')
@login_required
def api_lock_status():
    return jsonify(lock.obter_status())


@app.route('/api/sistema/travar', methods=['POST'])
@login_required
def api_lock_travar():
    return jsonify(lock.travar())


@app.route(
    '/api/sistema/destravar',
    methods=['POST'],
)
@login_required
def api_lock_destravar():
    return jsonify(lock.destravar())


# ════════════════════════════════════════════════════════
# ROTAS - FLATPAK
# ════════════════════════════════════════════════════════

@app.route('/flatpak')
@login_required
def pagina_flatpak():
    return render_template(
        'flatpak.html',
        status=flatpak.obter_status(),
    )


@app.route('/api/flatpak/status')
@login_required
def api_flatpak_status():
    return jsonify(flatpak.obter_status())


@app.route(
    '/api/flatpak/atualizar',
    methods=['POST'],
)
@login_required
def api_flatpak_atualizar():
    return jsonify(flatpak.atualizar_todos())


@app.route(
    '/api/flatpak/atualizar/usuario',
    methods=['POST'],
)
@login_required
def api_flatpak_usuario():
    dados   = request.get_json() or {}
    usuario = dados.get('usuario', '')
    if not usuario:
        return jsonify(
            {'sucesso': False,
             'erro': 'Informe o usuário'}
        )
    return jsonify(flatpak.atualizar_usuario(usuario))


# ════════════════════════════════════════════════════════
# AGENDAMENTO
# ════════════════════════════════════════════════════════

def _agendar_tarefas():
    if schedule is None:
        logger.warning(
            "schedule não instalado - "
            "agendamento desabilitado. "
            "Instale: pip install schedule"
        )
        return

    def _verificar_dns():
        try:
            dns.verificar_e_corrigir()
        except Exception as e:
            logger.error(f"schedule dns: {e}")

    def _atualizar_flatpak_auto():
        try:
            if upd._config.get('auto_flatpak', True):
                logger.info("Auto-update Flatpak...")
                flatpak.atualizar_todos()
        except Exception as e:
            logger.error(f"schedule flatpak: {e}")

    def _atualizar_debian_auto():
        try:
            if upd._config.get('auto_debian', True):
                logger.info("Auto-update Debian...")
                upd.atualizar_debian(
                    callback_destravar=(
                        lock.callback_atualizacao
                    )
                )
        except Exception as e:
            logger.error(f"schedule debian: {e}")

    schedule.every(5).minutes.do(_verificar_dns)
    schedule.every().day.at("04:00").do(
        _atualizar_flatpak_auto
    )
    schedule.every().day.at("03:00").do(
        _atualizar_debian_auto
    )

    def _loop():
        logger.info("Agendador iniciado")
        while True:
            try:
                schedule.run_pending()
            except Exception as e:
                logger.error(f"schedule loop: {e}")
            time.sleep(60)

    threading.Thread(
        target=_loop, daemon=True
    ).start()
    logger.info("Agendamento configurado")


# ════════════════════════════════════════════════════════
# INICIALIZAÇÃO
# ════════════════════════════════════════════════════════

def _inicializar_sistema():
    try:
        dirs = [
            os.path.join(BASE_DIR, 'dados'),
            os.path.join(BASE_DIR, 'dados', 'quarentena'),
            os.path.join(BASE_DIR, 'dados', 'logs'),
            '/var/log/rrfs',
        ]
        for d in dirs:
            os.makedirs(d, exist_ok=True)

        try:
            dns.verificar_e_corrigir()
        except Exception as e:
            logger.warning(f"DNS init: {e}")

        logger.info("Sistema inicializado!")

    except Exception as e:
        logger.error(f"_inicializar_sistema: {e}")


# ════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════

def main():
    logger.info("=" * 52)
    logger.info("  RRFS Proteção OS - Iniciando")
    logger.info(f"  Base  : {BASE_DIR}")
    logger.info("  Porta : 2562")
    logger.info("  Acesso: http://localhost:2562")
    logger.info("=" * 52)

    _inicializar_sistema()
    _agendar_tarefas()

    app.run(
        host='0.0.0.0',
        port=2562,
        debug=False,
        threaded=True,
        use_reloader=False,
    )


if __name__ == '__main__':
    main()
