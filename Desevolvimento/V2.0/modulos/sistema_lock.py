#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sistema Lock - RRFS Proteção OS
CORRIGIDO: Libvirt/KVM livre para máquinas virtuais
"""

import os
import json
import logging
import threading
from datetime import datetime

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.SistemaLock')


class SistemaLockManager:

    # Diretórios SEMPRE livres
    DIRS_LIVRES = [
        '/tmp',
        '/var/tmp',
        '/home',
        '/root',
        '/var/log',
        '/var/lib',          # Inclui libvirt
        '/var/run',
        '/var/spool',
        '/var/cache',
        '/run',
        '/proc',
        '/sys',
        '/dev',
        '/media',
        '/mnt',
        '/lost+found',
        '/snap',
        '/boot',
        # ── REDE ──────────────────────────────────
        '/etc/NetworkManager',
        '/var/lib/NetworkManager',
        '/etc/network',
        '/etc/wpa_supplicant',
        '/var/lib/dhcp',
        '/var/lib/dhclient',
        # ── VIRTUALIZAÇÃO (KVM/QEMU) ──────────────
        '/var/lib/libvirt',
        '/etc/libvirt',
        '/run/libvirt',
    ]

    DIRS_TRAVAR = [
        '/bin',
        '/sbin',
        '/usr/bin',
        '/usr/sbin',
        '/usr/lib',
        '/usr/lib32',
        '/usr/lib64',
        '/usr/libx32',
        '/usr/share',
        '/usr/include',
        '/lib',
        '/lib32',
        '/lib64',
        '/libx32',
        '/opt',
    ]

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'lock_config.json'
        )
        self._config  = self._carregar()
        self._lock    = threading.Lock()
        self._operando = False

        self.DIRS_LIVRES.append(base_dir)
        self.DIRS_LIVRES.append('/opt/rrfs-protecao')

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
        try:
            os.makedirs(
                os.path.dirname(self._cfg_path),
                exist_ok=True
            )
            with open(self._cfg_path, 'w') as f:
                json.dump(
                    self._config, f,
                    indent=2, ensure_ascii=False
                )
        except Exception as e:
            logger.error(f"lock salvar: {e}")

    def obter_status(self) -> dict:
        try:
            r = executar_comando(
                'lsattr -d /usr/bin 2>/dev/null',
                timeout=5
            )
            travado_real = (
                r['sucesso'] and
                'i' in r.get('saida', '').split()[0]
                if r['saida'] else False
            )

            return {
                'travado':           travado_real,
                'config_travado':    self._config.get(
                    'travado', False
                ),
                'operando':          self._operando,
                'ultimo_travamento': self._config.get(
                    'ultimo_travamento', '--'
                ),
                'ultimo_destrave':   self._config.get(
                    'ultimo_destrave', '--'
                ),
                'dirs_protegidos':   self.DIRS_TRAVAR,
                'dirs_livres':       self.DIRS_LIVRES,
                'historico':         self._config.get(
                    'historico', []
                )[:5],
                'timestamp':         datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"lock obter_status: {e}")
            return {
                'travado': False,
                'erro': str(e)
            }

    def travar(self) -> dict:
        if self._operando:
            return {
                'sucesso': False,
                'erro': 'Operação já em andamento'
            }

        def _rodar():
            self._operando = True
            erros = []
            try:
                logger.info("Iniciando travamento do sistema...")

                self._liberar_networkmanager()
                self._liberar_libvirt()

                for d in self.DIRS_TRAVAR:
                    if not os.path.exists(d):
                        continue

                    if self._e_dir_livre(d):
                        logger.debug(f"Pulando dir livre: {d}")
                        continue

                    if d == '/etc':
                        self._travar_etc_seletivo()
                        continue

                    r = executar_comando(
                        f'find {d} -maxdepth 3 '
                        f'-not -path "*/proc/*" '
                        f'-not -path "*/sys/*" '
                        f'-not -path "*/NetworkManager/*" '
                        f'-not -path "*/network/*" '
                        f'-not -path "*/libvirt/*" '
                        f'2>/dev/null | '
                        f'xargs -r chattr +i 2>/dev/null',
                        timeout=60
                    )
                    if not r['sucesso']:
                        erros.append(d)
                        logger.warning(f"Falha ao travar: {d}")
                    else:
                        logger.debug(f"Travado: {d}")

                self._liberar_networkmanager()
                self._liberar_libvirt()

                self._config['travado']           = True
                self._config['ultimo_travamento'] = \
                    datetime.now().strftime('%d/%m/%Y %H:%M')
                self._registrar_historico('travou')
                self._salvar()
                logger.info("Sistema travado! NetworkManager e Libvirt livres.")

            except Exception as e:
                logger.error(f"lock travar: {e}")
            finally:
                self._operando = False

        threading.Thread(
            target=_rodar, daemon=True
        ).start()
        return {
            'sucesso': True,
            'mensagem': 'Travamento iniciado...'
        }

    def _travar_etc_seletivo(self):
        try:
            cmds = [
                'chattr +i /etc/passwd 2>/dev/null',
                'chattr +i /etc/shadow 2>/dev/null',
                'chattr +i /etc/group 2>/dev/null',
                'chattr +i /etc/sudoers 2>/dev/null',
                'chattr +i /etc/fstab 2>/dev/null',
                'chattr +i /etc/hosts 2>/dev/null',
                'chattr +i /etc/hostname 2>/dev/null',
            ]
            for cmd in cmds:
                executar_comando(cmd, timeout=5)

            logger.debug("/etc travado seletivamente")
        except Exception as e:
            logger.error(f"_travar_etc_seletivo: {e}")

    def _liberar_networkmanager(self):
        try:
            dirs_rede = [
                '/etc/NetworkManager',
                '/var/lib/NetworkManager',
                '/etc/network',
                '/etc/wpa_supplicant',
                '/var/lib/dhcp',
                '/var/lib/dhclient',
            ]
            for d in dirs_rede:
                if os.path.exists(d):
                    executar_comando(
                        f'chattr -R -i {d} 2>/dev/null',
                        timeout=30
                    )
                    executar_comando(
                        f'chattr -i {d} 2>/dev/null',
                        timeout=5
                    )
            logger.debug("NetworkManager liberado")
        except Exception as e:
            logger.error(f"_liberar_networkmanager: {e}")

    def _liberar_libvirt(self):
        """
        NOVO: Libera libvirt para máquinas virtuais KVM/QEMU
        """
        try:
            dirs_virt = [
                '/var/lib/libvirt',
                '/etc/libvirt',
                '/run/libvirt',
                '/var/cache/libvirt',
            ]
            for d in dirs_virt:
                if os.path.exists(d):
                    executar_comando(
                        f'chattr -R -i {d} 2>/dev/null',
                        timeout=30
                    )
                    executar_comando(
                        f'chattr -i {d} 2>/dev/null',
                        timeout=5
                    )
            logger.debug("Libvirt liberado para VMs")
        except Exception as e:
            logger.error(f"_liberar_libvirt: {e}")

    def destravar(self) -> dict:
        if self._operando:
            return {
                'sucesso': False,
                'erro': 'Operação já em andamento'
            }

        def _rodar():
            self._operando = True
            try:
                logger.info("Iniciando destravamento...")

                todos_dirs = self.DIRS_TRAVAR + [
                    '/etc/resolv.conf'
                ]

                for d in todos_dirs:
                    if not os.path.exists(d):
                        continue
                    executar_comando(
                        f'chattr -R -i {d} 2>/dev/null',
                        timeout=60
                    )
                    executar_comando(
                        f'chattr -i {d} 2>/dev/null',
                        timeout=5
                    )

                for d in self.DIRS_LIVRES:
                    if os.path.exists(d):
                        executar_comando(
                            f'chattr -R -i {d} 2>/dev/null',
                            timeout=30
                        )

                self._config['travado']         = False
                self._config['ultimo_destrave'] = \
                    datetime.now().strftime('%d/%m/%Y %H:%M')
                self._registrar_historico('destravou')
                self._salvar()
                logger.info("Sistema destravado!")

            except Exception as e:
                logger.error(f"lock destravar: {e}")
            finally:
                self._operando = False

        threading.Thread(
            target=_rodar, daemon=True
        ).start()
        return {
            'sucesso': True,
            'mensagem': 'Destravamento iniciado...'
        }

    def destravar_sincrono(self) -> bool:
        try:
            logger.info("Destravamento síncrono...")
            for d in self.DIRS_TRAVAR + ['/etc/resolv.conf']:
                if os.path.exists(d):
                    executar_comando(
                        f'chattr -R -i {d} 2>/dev/null',
                        timeout=60
                    )
                    executar_comando(
                        f'chattr -i {d} 2>/dev/null',
                        timeout=5
                    )
            self._config['travado'] = False
            self._salvar()
            return True
        except Exception as e:
            logger.error(f"lock destravar_sincrono: {e}")
            return False

    def travar_sincrono(self) -> bool:
        try:
            logger.info("Travamento síncrono...")
            self._liberar_networkmanager()
            self._liberar_libvirt()

            for d in self.DIRS_TRAVAR:
                if not os.path.exists(d):
                    continue
                if self._e_dir_livre(d):
                    continue
                if d == '/etc':
                    self._travar_etc_seletivo()
                    continue
                executar_comando(
                    f'find {d} -maxdepth 3 '
                    f'-not -path "*/NetworkManager/*" '
                    f'-not -path "*/libvirt/*" '
                    f'2>/dev/null | '
                    f'xargs -r chattr +i 2>/dev/null',
                    timeout=60
                )

            self._liberar_networkmanager()
            self._liberar_libvirt()
            self._config['travado'] = True
            self._salvar()
            return True
        except Exception as e:
            logger.error(f"lock travar_sincrono: {e}")
            return False

    def _e_dir_livre(self, path: str) -> bool:
        for livre in self.DIRS_LIVRES:
            if path == livre or path.startswith(livre + '/'):
                return True
        return False

    def _registrar_historico(self, acao: str):
        try:
            hist = self._config.get('historico', [])
            hist.insert(0, {
                'acao': acao,
                'data': datetime.now().isoformat(),
            })
            self._config['historico'] = hist[:20]
        except Exception as e:
            logger.error(f"lock historico: {e}")

    def callback_atualizacao(self, travar: bool):
        if travar:
            self.travar_sincrono()
        else:
            self.destravar_sincrono()
