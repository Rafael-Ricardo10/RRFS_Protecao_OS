#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RRFS Proteção OS - Desktop/Notebook Debian
Interface web: localhost:2562 (SOMENTE local por padrão)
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
from modulos.monitor_rede    import MonitorRedeManager
from modulos.autonomo        import SistemaAutonomo
from modulos.notificacoes    import NotificacoesManager
from modulos.logs_manager    import LogsManager
from modulos.servicos_manager import ServicosManager
from modulos.ramdisk_manager import RamdiskManager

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
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'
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
monrede = MonitorRedeManager(BASE_DIR)
notif   = NotificacoesManager(BASE_DIR)
logs_mgr = LogsManager(BASE_DIR)
servicos_mgr = ServicosManager(BASE_DIR)
ramdisk = RamdiskManager(BASE_DIR)

# Sistema autônomo
autonomo = SistemaAutonomo(BASE_DIR, {
    'antivirus':    av,
    'selinux':      selinux,
    'firewall':     fw,
    'dns':          dns,
    'atualizacoes': upd,
    'lock':         lock,
    'notificacoes': notif,
    'logs':         logs_mgr,
    'servicos':     servicos_mgr,
    'ramdisk':      ramdisk,
})

# ════════════════════════════════════════════════════════
# AUTENTICAÇÃO
# ════════════════════════════════════════════════════════

def _verificar_via_shadow(senha: str) -> bool:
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

                if hash_shadow in ('*', '!', '!!', '', '!*'):
                    logger.warning("root sem senha ou bloqueado")
                    return False

                if hash_shadow.startswith('$y$') or \
                   hash_shadow.startswith('$gy$'):
                    return _verificar_yescrypt(senha, hash_shadow)

                return _verificar_crypt(senha, hash_shadow)

    except PermissionError:
        logger.warning("Sem permissão para ler /etc/shadow")
        return False
    except FileNotFoundError:
        logger.error("/etc/shadow não encontrado")
        return False
    except Exception as e:
        logger.error(f"_verificar_via_shadow: {e}")
        return False

    return False


def _verificar_crypt(senha: str, hash_shadow: str) -> bool:
    return _crypt_ctypes(senha, hash_shadow)


def _crypt_ctypes(senha: str, hash_shadow: str) -> bool:
    """crypt() da libcrypt (libxcrypt) via ctypes: suporta yescrypt."""
    import ctypes
    import ctypes.util
    import hmac
    nomes = ['libcrypt.so.1', 'libcrypt.so.2']
    for lib in ('crypt', 'xcrypt'):
        n = ctypes.util.find_library(lib)
        if n:
            nomes.append(n)
    for nome in nomes:
        try:
            libcrypt = ctypes.CDLL(nome)
            libcrypt.crypt.restype  = ctypes.c_char_p
            libcrypt.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            res = libcrypt.crypt(
                senha.encode('utf-8'), hash_shadow.encode('utf-8')
            )
            if res:
                return hmac.compare_digest(
                    res.decode('utf-8', errors='replace'), hash_shadow
                )
        except Exception:
            continue
    return False


def _verificar_yescrypt(senha: str, hash_shadow: str) -> bool:
    return _crypt_ctypes(senha, hash_shadow)


def verificar_senha_root(senha: str) -> bool:
    if not senha:
        return False

    logger.debug("Verificando senha root...")

    try:
        resultado = _verificar_via_shadow(senha)
        if resultado:
            logger.info("Login OK via shadow")
            return True
        logger.info("Senha incorreta (shadow)")
        return False
    except PermissionError:
        logger.warning("Sem acesso ao shadow")
    except Exception as e:
        logger.warning(f"Shadow falhou: {e}")

    logger.error("Autenticação falhou")
    return False


# ── Proteções do painel ───────────────────────────────────
BIND_HOST = os.environ.get('RRFS_HOST', '127.0.0.1')
BIND_PORT = 2562
_HOSTS_LOCAIS = ('localhost', '127.0.0.1', '::1')
_tentativas: dict = {}          # ip -> [falhas, inicio]
_MAX_FALHAS, _JANELA_S = 5, 300


@app.before_request
def _protecao_web():
    # 1) Anti DNS-rebinding: com bind local, só aceita Host local
    if BIND_HOST in _HOSTS_LOCAIS:
        host = (request.host or '').rsplit(':', 1)[0].strip('[]').lower()
        if host not in _HOSTS_LOCAIS:
            return 'Host inválido', 400
    # 2) Anti CSRF: requisição que muda estado precisa ser da MESMA origem
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        from urllib.parse import urlparse
        # Navegadores modernos informam a origem da requisição
        sfs = request.headers.get('Sec-Fetch-Site')
        if sfs:
            if sfs not in ('same-origin', 'none'):
                return jsonify({'erro': 'Origem inválida'}), 403
        else:
            origem = request.headers.get('Origin')
            if origem == 'null':          # alguns navegadores/políticas
                origem = request.headers.get('Referer')
            if origem and urlparse(origem).netloc != request.host:
                return jsonify({'erro': 'Origem inválida'}), 403


@app.after_request
def _cabecalhos(resp):
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'same-origin'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


def _bloqueado(ip: str) -> bool:
    reg = _tentativas.get(ip)
    if not reg:
        return False
    if time.time() - reg[1] > _JANELA_S:
        _tentativas.pop(ip, None)
        return False
    return reg[0] >= _MAX_FALHAS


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
        ip = request.remote_addr or '?'
        if _bloqueado(ip):
            return render_template(
                'login.html',
                erro='Muitas tentativas. Aguarde 5 minutos.'
            ), 429
        if verificar_senha_root(senha):
            _tentativas.pop(ip, None)
            session['autenticado'] = True
            session.permanent      = True
            logger.info("Login realizado com sucesso")
            return redirect(url_for('dashboard'))
        erro = 'Senha incorreta'
        reg = _tentativas.setdefault(ip, [0, time.time()])
        reg[0] += 1
        time.sleep(1)           # freia força bruta
        logger.warning(f"Tentativa de login falhou ({ip})")

    return render_template('login.html', erro=erro)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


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
            agora=datetime.now().strftime('%d/%m/%Y %H:%M'),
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
            'ultima_atualizacao': av_s.get('ultima_atualizacao', '--'),
            'ultimo_scan':  av_s.get('ultimo_scan_diario', '--'),
            'protecao_tempo_real': av_s.get('protecao_tempo_real', False),
        }
    except Exception as e:
        logger.error(f"status antivirus: {e}")
        resultado['antivirus'] = {'instalado': False}

    try:
        fw_s = fw.obter_status()
        resultado['firewall'] = {
            'ativo':            fw_s.get('ativo', False),
            'politica_entrada': fw_s.get('politica_entrada', 'deny'),
            'politica_saida':   fw_s.get('politica_saida', 'allow'),
            'total_regras':     len(fw_s.get('regras', [])),
            'log_nivel':        fw_s.get('log_nivel', 'low'),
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
            'perfis_enforce': aa_s.get('perfis_enforce', 0),
        }
    except Exception as e:
        logger.error(f"status selinux: {e}")
        resultado['selinux'] = {'ativo': False}

    try:
        lk_s = lock.obter_status()
        resultado['lock'] = {
            'travado':  lk_s.get('travado', False),
            'operando': lk_s.get('operando', False),
            'ultimo_travamento': lk_s.get('ultimo_travamento', '--'),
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
            'porta_primaria': dns_s.get('porta_primaria', 53),
            'modo':         dns_s.get('modo', 'direto'),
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
            'pendentes':      len(upd_s.get('pendentes_debian', [])),
        }
    except Exception as e:
        logger.error(f"status atualizacoes: {e}")
        resultado['atualizacoes'] = {'atualizando': False}

    try:
        rede_s = monrede.obter_status()
        resultado['rede'] = {
            'interfaces':   rede_s.get('interfaces', []),
            'conexoes':     rede_s.get('conexoes', {}),
            'trafico':      rede_s.get('trafico', {}),
            'velocidade':   rede_s.get('velocidade', {}),
            'total_rx_mb':  round(rede_s.get('total_rx', 0) / 1024 / 1024, 2),
            'total_tx_mb':  round(rede_s.get('total_tx', 0) / 1024 / 1024, 2),
        }
    except Exception as e:
        logger.error(f"status rede: {e}")
        resultado['rede'] = {'interfaces': []}

    try:
        auto_s = autonomo.obter_status()
        resultado['autonomo'] = {
            'executando':         auto_s.get('executando', False),
            'ultima_verificacao': auto_s.get('ultima_verificacao', '--'),
            'alertas_pendentes':  auto_s.get('alertas_pendentes', []),
            'ssd_detectado':      auto_s.get('ssd_detectado', False),
            'trim_habilitado':    auto_s.get('trim_habilitado', False),
            'ultimas_acoes':      auto_s.get('ultimas_acoes', [])[:8],
        }
    except Exception as e:
        logger.error(f"status autonomo: {e}")
        resultado['autonomo'] = {'executando': False}

    try:
        resultado['ramdisk'] = ramdisk.obter_status()
    except Exception as e:
        logger.error(f"status ramdisk: {e}")
        resultado['ramdisk'] = {'alvos': [], 'erro': str(e)}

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
    return render_template('antivirus.html', status=av.obter_status())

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

@app.route('/api/antivirus/scan/parar', methods=['POST'])
@login_required
def api_av_scan_parar():
    return jsonify(av.parar_scan())

@app.route('/api/antivirus/quarentena')
@login_required
def api_av_quarentena():
    return jsonify(av.listar_quarentena())

@app.route('/api/antivirus/quarentena/restaurar', methods=['POST'])
@login_required
def api_av_restaurar():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(av.restaurar_quarentena(rid))

@app.route('/api/antivirus/quarentena/remover', methods=['POST'])
@login_required
def api_av_remover():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(av.remover_quarentena(rid))

@app.route('/api/antivirus/protecao', methods=['POST'])
@login_required
def api_av_protecao():
    dados = request.get_json() or {}
    ativo = dados.get('ativo', False)
    return jsonify(av.configurar_protecao_tempo_real(ativo))


# ════════════════════════════════════════════════════════
# ROTAS - FIREWALL
# ════════════════════════════════════════════════════════

@app.route('/firewall')
@login_required
def pagina_firewall():
    status = fw.obter_status()
    status['interfaces'] = fw.listar_interfaces()
    return render_template('firewall.html', status=status)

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

@app.route('/api/firewall/recarregar', methods=['POST'])
@login_required
def api_fw_recarregar():
    return jsonify(fw.recarregar())

@app.route('/api/firewall/resetar', methods=['POST'])
@login_required
def api_fw_resetar():
    return jsonify(fw.resetar())

@app.route('/api/firewall/politicas', methods=['POST'])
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

@app.route('/api/firewall/regra/adicionar', methods=['POST'])
@login_required
def api_fw_adicionar():
    dados = request.get_json() or {}
    return jsonify(fw.adicionar_regra(dados))

@app.route('/api/firewall/regra/remover/numero', methods=['POST'])
@login_required
def api_fw_remover_numero():
    dados  = request.get_json() or {}
    numero = dados.get('numero', 0)
    try:
        numero = int(numero)
    except Exception:
        return jsonify({'sucesso': False, 'erro': 'Número inválido'})
    return jsonify(fw.remover_regra_numero(numero))

@app.route('/api/firewall/regra/remover/id', methods=['POST'])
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

@app.route('/api/firewall/perfil/salvar', methods=['POST'])
@login_required
def api_fw_perfil_salvar():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.salvar_perfil(nome))

@app.route('/api/firewall/perfil/carregar', methods=['POST'])
@login_required
def api_fw_perfil_carregar():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.carregar_perfil(nome))

@app.route('/api/firewall/perfil/remover', methods=['POST'])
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
    return render_template('selinux.html', status=selinux.obter_status())

@app.route('/api/selinux/status')
@login_required
def api_selinux_status():
    return jsonify(selinux.obter_status())

@app.route('/api/selinux/ativar', methods=['POST'])
@login_required
def api_selinux_ativar():
    return jsonify(selinux.ativar())

@app.route('/api/selinux/desativar', methods=['POST'])
@login_required
def api_selinux_desativar():
    return jsonify(selinux.desativar())

@app.route('/api/selinux/perfil', methods=['POST'])
@login_required
def api_selinux_perfil():
    dados  = request.get_json() or {}
    perfil = dados.get('perfil', '')
    acao   = dados.get('acao', 'enforce')
    return jsonify(selinux.gerenciar_perfil(perfil, acao))


# ════════════════════════════════════════════════════════
# ROTAS - ATUALIZAÇÕES
# ════════════════════════════════════════════════════════

@app.route('/atualizacoes')
@login_required
def pagina_atualizacoes():
    return render_template('atualizacoes.html', status=upd.obter_status())

@app.route('/api/atualizacoes/status')
@login_required
def api_upd_status():
    return jsonify(upd.obter_status())

@app.route('/api/atualizacoes/debian', methods=['POST'])
@login_required
def api_upd_debian():
    return jsonify(upd.atualizar_debian(callback_destravar=lock.callback_atualizacao))

@app.route('/api/atualizacoes/flatpak', methods=['POST'])
@login_required
def api_upd_flatpak():
    return jsonify(upd.atualizar_flatpak())

@app.route('/api/atualizacoes/status_live')
@login_required
def api_upd_status_live():
    return jsonify(upd.status_atualizacao())

@app.route('/api/atualizacoes/configurar', methods=['POST'])
@login_required
def api_upd_configurar():
    dados        = request.get_json() or {}
    auto_debian  = dados.get('auto_debian',  True)
    auto_flatpak = dados.get('auto_flatpak', True)
    intervalo    = dados.get('intervalo_h',  24)
    return jsonify(upd.configurar_auto(auto_debian, auto_flatpak, intervalo))


# ════════════════════════════════════════════════════════
# ROTAS - DNS
# ════════════════════════════════════════════════════════

@app.route('/dns')
@login_required
def pagina_dns():
    return render_template('dns.html', status=dns.obter_status())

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
    porta1   = dados.get('porta_primaria', 53)
    porta2   = dados.get('porta_secundaria', 53)
    forcar   = bool(dados.get('forcar', False))
    return jsonify(dns.configurar(
        preset, dns1, dns2, proteger, porta1, porta2, forcar
    ))

@app.route('/api/dns/testar', methods=['POST'])
@login_required
def api_dns_testar():
    dados = request.get_json() or {}
    return jsonify(dns.testar(dados.get('ip'), dados.get('porta', 53)))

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
    return render_template('sistema.html', status=lock.obter_status())

@app.route('/api/sistema/status')
@login_required
def api_lock_status():
    return jsonify(lock.obter_status())

@app.route('/api/sistema/travar', methods=['POST'])
@login_required
def api_lock_travar():
    return jsonify(lock.travar())

@app.route('/api/sistema/destravar', methods=['POST'])
@login_required
def api_lock_destravar():
    return jsonify(lock.destravar())


# ════════════════════════════════════════════════════════
# ROTAS - FLATPAK
# ════════════════════════════════════════════════════════

@app.route('/flatpak')
@login_required
def pagina_flatpak():
    return render_template('flatpak.html', status=flatpak.obter_status())

@app.route('/api/flatpak/status')
@login_required
def api_flatpak_status():
    return jsonify(flatpak.obter_status())

@app.route('/api/flatpak/atualizar', methods=['POST'])
@login_required
def api_flatpak_atualizar():
    return jsonify(flatpak.atualizar_todos())

@app.route('/api/flatpak/atualizar/usuario', methods=['POST'])
@login_required
def api_flatpak_usuario():
    dados   = request.get_json() or {}
    usuario = dados.get('usuario', '')
    if not usuario:
        return jsonify({'sucesso': False, 'erro': 'Informe o usuário'})
    return jsonify(flatpak.atualizar_usuario(usuario))


# ════════════════════════════════════════════════════════
# ROTAS - MONITOR DE REDE
# ════════════════════════════════════════════════════════

@app.route('/rede')
@login_required
def pagina_rede():
    return render_template('rede.html', status=monrede.obter_status())

@app.route('/api/rede/status')
@login_required
def api_rede_status():
    return jsonify(monrede.obter_status())

@app.route('/api/rede/resetar', methods=['POST'])
@login_required
def api_rede_resetar():
    return jsonify(monrede.resetar_contadores())


# ════════════════════════════════════════════════════════
# ROTAS - LOGS
# ════════════════════════════════════════════════════════

@app.route('/logs')
@login_required
def pagina_logs():
    return render_template('logs.html', status=logs_mgr.obter_status())

@app.route('/api/logs/status')
@login_required
def api_logs_status():
    return jsonify(logs_mgr.obter_status())

@app.route('/api/logs/ler')
@login_required
def api_logs_ler():
    path = request.args.get('path', '')
    linhas = request.args.get('linhas', 200, type=int)
    return jsonify(logs_mgr.ler_log(path, linhas))

@app.route('/api/logs/renomear', methods=['POST'])
@login_required
def api_logs_renomear():
    dados = request.get_json() or {}
    path = dados.get('path', '')
    return jsonify(logs_mgr.renomear_log_com_erro(path))

@app.route('/api/logs/limpar', methods=['POST'])
@login_required
def api_logs_limpar():
    dados = request.get_json() or {}
    path = dados.get('path', '')
    return jsonify(logs_mgr.limpar_log(path))


# ════════════════════════════════════════════════════════
# ROTAS - SERVIÇOS
# ════════════════════════════════════════════════════════

@app.route('/servicos')
@login_required
def pagina_servicos():
    return render_template('servicos.html', status=servicos_mgr.obter_status())

@app.route('/api/servicos/status')
@login_required
def api_servicos_status():
    return jsonify(servicos_mgr.obter_status())

@app.route('/api/servicos/buscar')
@login_required
def api_servicos_buscar():
    termo = request.args.get('termo', '')
    return jsonify(servicos_mgr.buscar_servico(termo))

@app.route('/api/servicos/iniciar', methods=['POST'])
@login_required
def api_servicos_iniciar():
    dados = request.get_json() or {}
    nome = dados.get('nome', '')
    return jsonify(servicos_mgr.iniciar_servico(nome))

@app.route('/api/servicos/parar', methods=['POST'])
@login_required
def api_servicos_parar():
    dados = request.get_json() or {}
    nome = dados.get('nome', '')
    return jsonify(servicos_mgr.parar_servico(nome))

@app.route('/api/servicos/reiniciar', methods=['POST'])
@login_required
def api_servicos_reiniciar():
    dados = request.get_json() or {}
    nome = dados.get('nome', '')
    return jsonify(servicos_mgr.reiniciar_servico(nome))


# ════════════════════════════════════════════════════════
# ROTAS - RAM DISK
# ════════════════════════════════════════════════════════

@app.route('/ramdisk')
@login_required
def pagina_ramdisk():
    try:
        return render_template('ramdisk.html', status=ramdisk.obter_status())
    except Exception as e:
        logger.warning(f"ramdisk.html indisponível: {e}")
        return jsonify(ramdisk.obter_status())

@app.route('/api/ramdisk/status')
@login_required
def api_ramdisk_status():
    return jsonify(ramdisk.obter_status())

@app.route('/api/ramdisk/configurar', methods=['POST'])
@login_required
def api_ramdisk_configurar():
    return jsonify(ramdisk.configurar(request.get_json() or {}))

@app.route('/api/ramdisk/aplicar', methods=['POST'])
@login_required
def api_ramdisk_aplicar():
    return jsonify(ramdisk.aplicar())

@app.route('/api/ramdisk/reverter', methods=['POST'])
@login_required
def api_ramdisk_reverter():
    return jsonify(ramdisk.reverter())


# ════════════════════════════════════════════════════════
# ROTAS - SISTEMA AUTÔNOMO
# ════════════════════════════════════════════════════════

@app.route('/autonomo')
@login_required
def pagina_autonomo():
    return render_template('autonomo.html', status=autonomo.obter_status())

@app.route('/api/autonomo/status')
@login_required
def api_autonomo_status():
    return jsonify(autonomo.obter_status())

@app.route('/api/autonomo/verificar', methods=['POST'])
@login_required
def api_autonomo_verificar():
    return jsonify(autonomo.verificar_e_corrigir())


# ════════════════════════════════════════════════════════
# AGENDAMENTO
# ════════════════════════════════════════════════════════

def _agendar_tarefas():
    if schedule is None:
        logger.warning("schedule não instalado - agendamento desabilitado")
        return

    def _verificar_dns():
        try:
            dns.verificar_e_corrigir()
        except Exception as e:
            logger.error(f"schedule dns: {e}")

    def _monitorar_servicos():
        try:
            servicos_mgr.verificar_servicos_criticos()
        except Exception as e:
            logger.error(f"schedule servicos: {e}")

    def _monitorar_logs():
        try:
            logs_mgr.monitorar_logs()
        except Exception as e:
            logger.error(f"schedule logs: {e}")

    # Atualizações (Debian/Flatpak) e verificação autônoma são
    # conduzidas pelo próprio SistemaAutonomo / monitor inteligente.
    # Agendar de novo aqui causava execuções duplicadas e concorrentes.
    schedule.every(5).minutes.do(_verificar_dns)
    schedule.every(15).minutes.do(_monitorar_servicos)
    schedule.every().hour.do(_monitorar_logs)

    def _loop():
        logger.info("Agendador iniciado")
        while True:
            try:
                schedule.run_pending()
            except Exception as e:
                logger.error(f"schedule loop: {e}")
            time.sleep(60)

    threading.Thread(target=_loop, daemon=True).start()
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

        try:
            autonomo.iniciar_monitoramento()
            logger.info("Sistema autônomo iniciado")
        except Exception as e:
            logger.error(f"Autonomo init: {e}")

        try:
            ramdisk.verificar_e_aplicar()
        except Exception as e:
            logger.error(f"RAM disk init: {e}")

        # Verificação inicial em segundo plano (não atrasa o painel)
        def _inicial():
            try:
                resultado = autonomo.verificar_e_corrigir()
                if resultado.get('alertas'):
                    logger.warning(
                        f"{len(resultado['alertas'])} alerta(s) detectado(s)"
                    )
            except Exception as e:
                logger.error(f"Verificação inicial: {e}")
        threading.Thread(target=_inicial, daemon=True).start()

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
    logger.info(f"  Porta : {BIND_PORT}")
    logger.info(f"  Acesso: http://localhost:{BIND_PORT} (bind {BIND_HOST})")
    logger.info("=" * 52)

    _inicializar_sistema()
    _agendar_tarefas()

    app.run(
        host=BIND_HOST,
        port=BIND_PORT,
        debug=False,
        threaded=True,
        use_reloader=False,
    )


if __name__ == '__main__':
    main()
