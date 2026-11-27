#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Logs Manager - RRFS Proteção OS
Monitora e renomeia logs com erros
"""

import os
import re
import json
import logging
import shutil
from datetime import datetime
from pathlib import Path

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.Logs')


class LogsManager:
    """
    Gerencia logs do sistema RRFS e do sistema Debian.
    - Lista logs
    - Detecta erros
    - Renomeia logs com erro
    - Monitora tamanho
    """

    LOGS_RRFS = [
        '/var/log/rrfs/sistema.log',
        '/var/log/rrfs/erro.log',
        '/var/log/rrfs/apt_auto.log',
        '/var/log/rrfs/flatpak_auto.log',
    ]

    LOGS_SISTEMA = [
        '/var/log/syslog',
        '/var/log/auth.log',
        '/var/log/kern.log',
        '/var/log/ufw.log',
        '/var/log/clamav/clamav.log',
        '/var/log/clamav/freshclam.log',
    ]

    PALAVRAS_ERRO = [
        'error', 'erro', 'fail', 'failed', 'falha',
        'critical', 'fatal', 'panic', 'exception',
        'denied', 'refused', 'reject', 'abort',
    ]

    def __init__(self, base_dir: str):
        self.base_dir = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'logs_config.json'
        )
        self._config = self._carregar()

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"logs carregar: {e}")
        return {
            'monitoramento_ativo': True,
            'renomear_erros':      True,
            'logs_renomeados':     [],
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
            logger.error(f"logs salvar: {e}")

    def obter_status(self) -> dict:
        """Lista todos os logs e detecta erros."""
        try:
            logs_rrfs = []
            logs_sistema = []

            # Logs RRFS
            for log_path in self.LOGS_RRFS:
                if os.path.exists(log_path):
                    info = self._analisar_log(log_path)
                    logs_rrfs.append(info)

            # Logs Sistema
            for log_path in self.LOGS_SISTEMA:
                if os.path.exists(log_path):
                    info = self._analisar_log(log_path)
                    logs_sistema.append(info)

            return {
                'logs_rrfs':           logs_rrfs,
                'logs_sistema':        logs_sistema,
                'total_logs':          len(logs_rrfs) + len(logs_sistema),
                'total_com_erro':      sum(
                    1 for l in logs_rrfs + logs_sistema
                    if l.get('tem_erro')
                ),
                'monitoramento_ativo': self._config.get(
                    'monitoramento_ativo', True
                ),
                'logs_renomeados':     self._config.get(
                    'logs_renomeados', []
                )[-20:],
                'timestamp':           datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"logs obter_status: {e}")
            return {'erro': str(e)}

    def _analisar_log(self, log_path: str) -> dict:
        """Analisa um arquivo de log."""
        try:
            stat = os.stat(log_path)
            tamanho = stat.st_size
            tamanho_mb = round(tamanho / 1024 / 1024, 2)

            # Ler últimas 100 linhas
            linhas = self._ler_ultimas_linhas(log_path, 100)

            # Detectar erros
            erros = 0
            for linha in linhas:
                linha_lower = linha.lower()
                if any(palavra in linha_lower for palavra in self.PALAVRAS_ERRO):
                    erros += 1

            tem_erro = erros > 0

            return {
                'path':       log_path,
                'nome':       os.path.basename(log_path),
                'tamanho':    tamanho,
                'tamanho_mb': tamanho_mb,
                'linhas':     len(linhas),
                'erros':      erros,
                'tem_erro':   tem_erro,
                'modificado': datetime.fromtimestamp(
                    stat.st_mtime
                ).strftime('%d/%m/%Y %H:%M'),
            }
        except Exception as e:
            logger.error(f"_analisar_log {log_path}: {e}")
            return {
                'path':     log_path,
                'nome':     os.path.basename(log_path),
                'erro':     str(e),
                'tem_erro': False,
            }

    def _ler_ultimas_linhas(
        self, log_path: str, n: int = 100
    ) -> list:
        """Lê últimas N linhas de um arquivo."""
        try:
            # Usar tail
            r = executar_comando(
                f'tail -n {n} "{log_path}" 2>/dev/null',
                timeout=10
            )
            if r['sucesso']:
                return r['saida'].splitlines()

            # Fallback: ler arquivo
            with open(log_path, 'r', errors='replace') as f:
                return f.readlines()[-n:]
        except Exception as e:
            logger.error(f"_ler_ultimas_linhas {log_path}: {e}")
            return []

    def ler_log(self, log_path: str, linhas: int = 200) -> dict:
        """Lê conteúdo de um log específico."""
        try:
            if not os.path.exists(log_path):
                return {
                    'sucesso': False,
                    'erro': 'Log não encontrado'
                }

            # Verificar se é um log permitido
            if log_path not in self.LOGS_RRFS + self.LOGS_SISTEMA:
                return {
                    'sucesso': False,
                    'erro': 'Log não autorizado'
                }

            conteudo = self._ler_ultimas_linhas(log_path, linhas)

            return {
                'sucesso':  True,
                'path':     log_path,
                'nome':     os.path.basename(log_path),
                'linhas':   conteudo,
                'total':    len(conteudo),
            }
        except Exception as e:
            logger.error(f"ler_log: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def renomear_log_com_erro(self, log_path: str) -> dict:
        """
        Renomeia log com erro adicionando timestamp.
        Ex: sistema.log -> sistema_ERRO_20240101_120000.log
        """
        try:
            if not os.path.exists(log_path):
                return {
                    'sucesso': False,
                    'erro': 'Log não encontrado'
                }

            # Apenas logs RRFS podem ser renomeados
            if log_path not in self.LOGS_RRFS:
                return {
                    'sucesso': False,
                    'erro': 'Apenas logs RRFS podem ser renomeados'
                }

            # Gerar novo nome
            dirname = os.path.dirname(log_path)
            basename = os.path.basename(log_path)
            nome, ext = os.path.splitext(basename)

            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            novo_nome = f"{nome}_ERRO_{timestamp}{ext}"
            novo_path = os.path.join(dirname, novo_nome)

            # Renomear
            shutil.move(log_path, novo_path)

            # Criar novo log vazio
            Path(log_path).touch()

            # Registrar
            renomeados = self._config.get('logs_renomeados', [])
            renomeados.insert(0, {
                'original':  log_path,
                'renomeado': novo_path,
                'data':      datetime.now().isoformat(),
            })
            self._config['logs_renomeados'] = renomeados[:50]
            self._salvar()

            return {
                'sucesso':   True,
                'mensagem':  f'Log renomeado para: {novo_nome}',
                'novo_path': novo_path,
            }
        except Exception as e:
            logger.error(f"renomear_log_com_erro: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def limpar_log(self, log_path: str) -> dict:
        """Limpa conteúdo de um log (trunca)."""
        try:
            if not os.path.exists(log_path):
                return {
                    'sucesso': False,
                    'erro': 'Log não encontrado'
                }

            if log_path not in self.LOGS_RRFS:
                return {
                    'sucesso': False,
                    'erro': 'Apenas logs RRFS podem ser limpos'
                }

            # Truncar arquivo
            with open(log_path, 'w') as f:
                f.write('')

            return {
                'sucesso':  True,
                'mensagem': f'Log limpo: {os.path.basename(log_path)}'
            }
        except Exception as e:
            logger.error(f"limpar_log: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def monitorar_logs(self) -> dict:
        """
        Monitora logs automaticamente.
        Renomeia logs com muitos erros.
        """
        try:
            if not self._config.get('monitoramento_ativo', True):
                return {
                    'sucesso': True,
                    'acao': 'monitoramento desativado'
                }

            renomeados = []

            for log_path in self.LOGS_RRFS:
                if not os.path.exists(log_path):
                    continue

                info = self._analisar_log(log_path)

                # Se tem mais de 50 erros, renomear
                if info.get('erros', 0) > 50:
                    r = self.renomear_log_com_erro(log_path)
                    if r['sucesso']:
                        renomeados.append(log_path)
                        logger.warning(
                            f"Log renomeado automaticamente: {log_path}"
                        )

            return {
                'sucesso':    True,
                'renomeados': renomeados,
                'total':      len(renomeados),
            }
        except Exception as e:
            logger.error(f"monitorar_logs: {e}")
            return {'sucesso': False, 'erro': str(e)}
