#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sistema Lock (chattr) - RRFS Proteção OS
Trava sistema em modo somente leitura.
Libera diretórios necessários (tmp, home, etc).
"""

import os
import json
import logging
import threading
from datetime import datetime

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.SistemaLock')


class SistemaLockManager:
    """
    Implementa proteção do sistema via chattr +i.
    Modo somente leitura similar ao Android.

    Diretórios SEMPRE livres (nunca travados):
    - /tmp, /var/tmp (temporários)
    - /home (usuários)
    - /root (root home)
    - /var/log (logs)
    - /var/lib (dados aplicações)
    - /var/run, /run (runtime)
    - /proc, /sys, /dev (kernel)
    - /media, /mnt (mídias)
    - diretório RRFS (dados)
    """

    # Diretórios que NUNCA devem ser travados
    DIRS_LIVRES = [
        '/tmp',
        '/var/tmp',
        '/home',
        '/root',
        '/var/log',
        '/var/lib',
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
        '/boot',        # Grub precisa escrever
    ]

    # Diretórios para travar (somente leitura)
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
        '/opt',         # exceto rrfs
        '/etc',         # arquivos de config
    ]

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'lock_config.json'
        )
        self._config  = self._carregar()
        self._lock    = threading.Lock()
        self._operando = False

        # Adicionar diretório RRFS à lista livre
        self.DIRS_LIVRES.append(base_dir)
        # Também libertar /opt/rrfs* especificamente
        self.DIRS_LIVRES.append('/opt/rrfs-protecao')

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

    # ════════════════════════════════════════════════════
    # STATUS
    # ════════════════════════════════════════════════════

    def obter_status(self) -> dict:
        try:
            # Verificar se /usr/bin está travado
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

    # ════════════════════════════════════════════════════
    # TRAVAR
    # ════════════════════════════════════════════════════

    def travar(self) -> dict:
        """
        Trava sistema com chattr +i.
        Somente os DIRS_TRAVAR são afetados.
        DIRS_LIVRES nunca são tocados.
        """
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

                for d in self.DIRS_TRAVAR:
                    if not os.path.exists(d):
                        continue

                    # Verificar se não é dir livre
                    if self._e_dir_livre(d):
                        logger.info(
                            f"Pulando dir livre: {d}"
                        )
                        continue

                    # Travar arquivos do diretório
                    # (não recursivo para evitar problemas)
                    r = executar_comando(
                        f'find {d} -maxdepth 3 '
                        f'-not -path "*/proc/*" '
                        f'-not -path "*/sys/*" '
                        f'2>/dev/null | '
                        f'xargs -r chattr +i 2>/dev/null',
                        timeout=60
                    )
                    if not r['sucesso']:
                        erros.append(d)
                        logger.warning(
                            f"Falha ao travar: {d}"
                        )
                    else:
                        logger.debug(f"Travado: {d}")

                # Travar o próprio diretório raiz
                # dos DIRS_TRAVAR
                for d in self.DIRS_TRAVAR:
                    if os.path.exists(d):
                        executar_comando(
                            f'chattr +i {d} 2>/dev/null',
                            timeout=5
                        )

                self._config['travado']           = True
                self._config['ultimo_travamento'] = \
                    datetime.now().strftime(
                        '%d/%m/%Y %H:%M'
                    )
                self._registrar_historico('travou')
                self._salvar()
                logger.info("Sistema travado com sucesso!")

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

    # ════════════════════════════════════════════════════
    # DESTRAVAR
    # ════════════════════════════════════════════════════

    def destravar(self) -> dict:
        """
        Remove chattr +i do sistema.
        Necessário antes de atualizações.
        """
        if self._operando:
            return {
                'sucesso': False,
                'erro': 'Operação já em andamento'
            }

        def _rodar():
            self._operando = True
            try:
                logger.info(
                    "Iniciando destravamento do sistema..."
                )

                # Destravar todos os possíveis dirs
                todos_dirs = self.DIRS_TRAVAR + [
                    '/etc/resolv.conf'  # DNS
                ]

                for d in todos_dirs:
                    if not os.path.exists(d):
                        continue

                    # Destravar recursivamente
                    executar_comando(
                        f'chattr -R -i {d} 2>/dev/null',
                        timeout=60
                    )
                    # Destravar o próprio dir
                    executar_comando(
                        f'chattr -i {d} 2>/dev/null',
                        timeout=5
                    )

                # Garantir que dirs livres estão livres
                for d in self.DIRS_LIVRES:
                    if os.path.exists(d):
                        executar_comando(
                            f'chattr -R -i {d} 2>/dev/null',
                            timeout=30
                        )

                self._config['travado']         = False
                self._config['ultimo_destrave'] = \
                    datetime.now().strftime(
                        '%d/%m/%Y %H:%M'
                    )
                self._registrar_historico('destravou')
                self._salvar()
                logger.info(
                    "Sistema destravado com sucesso!"
                )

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
        """
        Destrava de forma síncrona.
        Usado pelo sistema de atualização.
        """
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
        """
        Trava de forma síncrona.
        Usado após atualizações.
        """
        try:
            logger.info("Travamento síncrono...")
            for d in self.DIRS_TRAVAR:
                if not os.path.exists(d):
                    continue
                if self._e_dir_livre(d):
                    continue
                executar_comando(
                    f'find {d} -maxdepth 3 '
                    f'2>/dev/null | '
                    f'xargs -r chattr +i 2>/dev/null',
                    timeout=60
                )
                executar_comando(
                    f'chattr +i {d} 2>/dev/null',
                    timeout=5
                )
            self._config['travado'] = True
            self._salvar()
            return True
        except Exception as e:
            logger.error(f"lock travar_sincrono: {e}")
            return False

    # ── Helpers ───────────────────────────────────────────

    def _e_dir_livre(self, path: str) -> bool:
        """Verifica se path está na lista de dirs livres."""
        for livre in self.DIRS_LIVRES:
            if path == livre or path.startswith(
                livre + '/'
            ):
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
        """
        Callback para o módulo de atualizações.
        travar=False → destravar
        travar=True  → retravar
        """
        if travar:
            self.travar_sincrono()
        else:
            self.destravar_sincrono()
