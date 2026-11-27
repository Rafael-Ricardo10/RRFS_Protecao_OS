#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sistema Lock - RRFS Proteção OS
Protege binários/bibliotecas do sistema com chattr +i (imutável).

CORREÇÕES desta versão:
  - A pasta do próprio RRFS (dados/config) NUNCA é travada
    (antes o /opt travava o dados/*.json e nada mais era salvo).
  - '/opt' saiu da lista padrão (apps instalados ali costumam
    gravar arquivos ao lado do executável).
  - Atualização automática só RE-TRAVA se o sistema estava travado
    antes (antes sempre travava, mesmo se o usuário deixou livre).
  - Estado 'operando' definido ANTES da thread (sem condição de corrida).
  - Um único código de travar/destravar (antes duplicado).
  - Destravar não percorre mais /home e /var/lib inteiros.
  - Nunca usa shell com caminhos interpolados.
"""

import os
import json
import shlex
import logging
import threading
from datetime import datetime

from modulos.utils import executar_comando, salvar_json

logger = logging.getLogger('RRFS.SistemaLock')


class SistemaLockManager:

    # Diretórios SEMPRE livres (informativo + usado para não travar)
    DIRS_LIVRES = [
        '/tmp', '/var/tmp', '/home', '/root', '/var/log',
        '/var/lib', '/var/run', '/var/spool', '/var/cache',
        '/run', '/proc', '/sys', '/dev', '/media', '/mnt',
        '/lost+found', '/snap', '/boot', '/etc',
        # Rede
        '/etc/NetworkManager', '/var/lib/NetworkManager',
        '/etc/network', '/etc/wpa_supplicant',
        '/var/lib/dhcp', '/var/lib/dhclient',
        # Virtualização (KVM/QEMU)
        '/var/lib/libvirt', '/etc/libvirt', '/run/libvirt',
        '/var/cache/libvirt',
    ]

    DIRS_TRAVAR = [
        '/bin', '/sbin',
        '/usr/bin', '/usr/sbin',
        '/usr/lib', '/usr/lib32', '/usr/lib64', '/usr/libx32',
        '/usr/share', '/usr/include',
        '/lib', '/lib32', '/lib64', '/libx32',
    ]

    # Nunca travar (padrões de caminho para o find)
    EXCLUIR_SEMPRE = [
        '*/NetworkManager', '*/NetworkManager/*',
        '*/network', '*/network/*',
        '*/libvirt', '*/libvirt/*',
    ]

    # Arquivos de /etc travados com cuidado (opcional)
    ARQUIVOS_ETC = [
        '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/sudoers',
    ]

    def __init__(self, base_dir: str):
        self.base_dir  = os.path.abspath(base_dir)
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'lock_config.json'
        )
        self._config   = self._carregar()
        self._lock     = threading.RLock()
        self._operando = False
        self._retravar_apos_update = False

        self.DIRS_LIVRES = list(self.DIRS_LIVRES) + [
            self.base_dir, '/opt/rrfs-protecao'
        ]

    # ── Config ────────────────────────────────────────────

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"lock carregar: {e}")
        return {
            'travado':           False,
            'ultimo_travamento': '--',
            'ultimo_destrave':   '--',
            'historico':         [],
        }

    def _salvar(self):
        salvar_json(self._cfg_path, self._config)

    def _registrar_historico(self, acao: str):
        hist = self._config.get('historico', [])
        hist.insert(0, {'acao': acao, 'data': datetime.now().isoformat()})
        self._config['historico'] = hist[:20]

    # ── Status ────────────────────────────────────────────

    def _travado_real(self) -> bool:
        r = executar_comando(['lsattr', '-d', '/usr/bin'], timeout=5)
        if not r['sucesso'] or not r['saida']:
            return False
        flags = r['saida'].split()[0]
        return 'i' in flags

    def obter_status(self) -> dict:
        try:
            return {
                'travado':           self._travado_real(),
                'config_travado':    self._config.get('travado', False),
                'operando':          self._operando,
                'ultimo_travamento': self._config.get(
                    'ultimo_travamento', '--'
                ),
                'ultimo_destrave':   self._config.get(
                    'ultimo_destrave', '--'
                ),
                'dirs_protegidos':   self.DIRS_TRAVAR,
                'dirs_livres':       self.DIRS_LIVRES,
                'historico':         self._config.get('historico', [])[:5],
                'timestamp':         datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"lock obter_status: {e}")
            return {'travado': False, 'erro': str(e)}

    # ── Núcleo ────────────────────────────────────────────

    def _e_dir_livre(self, path: str) -> bool:
        for livre in self.DIRS_LIVRES:
            if path == livre or path.startswith(livre + '/'):
                return True
        return False

    def _chattr_recursivo(self, d: str, sinal: str, timeout: int = 90):
        """chattr -R -i / chattr -i em um diretório (sem shell)."""
        if not os.path.exists(d):
            return
        if sinal == '-i':
            executar_comando(['chattr', '-R', '-i', d], timeout=timeout)
            executar_comando(['chattr', '-i', d], timeout=10)

    def _liberar_essenciais(self):
        """Rede e libvirt sempre livres."""
        for d in (
            '/etc/NetworkManager', '/var/lib/NetworkManager',
            '/etc/network', '/etc/wpa_supplicant',
            '/var/lib/dhcp', '/var/lib/dhclient',
            '/var/lib/libvirt', '/etc/libvirt', '/run/libvirt',
            '/var/cache/libvirt', self.base_dir,
        ):
            self._chattr_recursivo(d, '-i', timeout=30)

    def _travar_diretorio(self, d: str) -> bool:
        """Trava arquivos/pastas até 3 níveis, pulando exclusões."""
        excl = []
        for pad in self.EXCLUIR_SEMPRE:
            excl += ['-path', pad, '-o']
        excl += ['-path', self.base_dir, '-o',
                 '-path', f'{self.base_dir}/*', '-o',
                 '-path', '/opt/rrfs-protecao', '-o',
                 '-path', '/opt/rrfs-protecao/*']
        partes = (
            ['find', d, '-maxdepth', '3', '('] + excl +
            [')', '-prune', '-o',
             '(', '-type', 'f', '-o', '-type', 'd', ')', '-print0']
        )
        cmd = (
            ' '.join(shlex.quote(p) for p in partes) +
            ' 2>/dev/null | xargs -0 -r chattr +i 2>/dev/null; true'
        )
        r = executar_comando(cmd, timeout=180)
        return r['sucesso']

    def _executar_travar(self):
        with self._lock:
            logger.info("Iniciando travamento do sistema...")
            self._liberar_essenciais()
            for d in self.DIRS_TRAVAR:
                if not os.path.exists(d) or self._e_dir_livre(d):
                    continue
                self._travar_diretorio(d)
            self._liberar_essenciais()
            self._config['travado'] = True
            self._config['ultimo_travamento'] = \
                datetime.now().strftime('%d/%m/%Y %H:%M')
            self._registrar_historico('travou')
            self._salvar()
            logger.info("Sistema travado (rede, libvirt e RRFS livres).")

    def _executar_destravar(self):
        with self._lock:
            logger.info("Iniciando destravamento...")
            for d in self.DIRS_TRAVAR + ['/etc/resolv.conf']:
                self._chattr_recursivo(d, '-i', timeout=120)
            for f in self.ARQUIVOS_ETC:
                if os.path.exists(f):
                    executar_comando(['chattr', '-i', f], timeout=5)
            self._chattr_recursivo(self.base_dir, '-i', timeout=30)
            self._config['travado'] = False
            self._config['ultimo_destrave'] = \
                datetime.now().strftime('%d/%m/%Y %H:%M')
            self._registrar_historico('destravou')
            self._salvar()
            logger.info("Sistema destravado!")

    def _iniciar_thread(self, alvo, nome):
        if self._operando:
            return {'sucesso': False, 'erro': 'Operação já em andamento'}
        self._operando = True          # ANTES da thread

        def _rodar():
            try:
                alvo()
            except Exception as e:
                logger.error(f"lock {nome}: {e}")
            finally:
                self._operando = False

        threading.Thread(target=_rodar, daemon=True).start()
        return {'sucesso': True, 'mensagem': f'{nome.capitalize()} iniciado...'}

    # ── API pública ───────────────────────────────────────

    def travar(self) -> dict:
        return self._iniciar_thread(self._executar_travar, 'travamento')

    def destravar(self) -> dict:
        return self._iniciar_thread(self._executar_destravar, 'destravamento')

    def travar_sincrono(self) -> bool:
        try:
            self._executar_travar()
            return True
        except Exception as e:
            logger.error(f"lock travar_sincrono: {e}")
            return False

    def destravar_sincrono(self) -> bool:
        try:
            self._executar_destravar()
            return True
        except Exception as e:
            logger.error(f"lock destravar_sincrono: {e}")
            return False

    def callback_atualizacao(self, travar: bool):
        """
        Chamado pelo módulo de atualizações.
          travar=False -> lembra se estava travado e destrava
          travar=True  -> só re-trava se estava travado antes
        """
        if not travar:
            self._retravar_apos_update = (
                self._config.get('travado', False) or
                self._travado_real()
            )
            self.destravar_sincrono()
        else:
            if self._retravar_apos_update:
                self.travar_sincrono()
            self._retravar_apos_update = False
