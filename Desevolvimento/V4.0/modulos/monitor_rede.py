#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Monitor de Rede - RRFS Proteção OS
CORRIGIDO: Conexões ativas agora funcionam
"""

import os
import re
import json
import logging
import threading
import time
from datetime import datetime
from collections import defaultdict

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.MonitorRede')


class MonitorRedeManager:

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'monitor_rede.json'
        )
        self._dados    = self._carregar()
        self._anterior = {}
        self._lock     = threading.Lock()

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"monitor_rede carregar: {e}")
        return {
            'total_rx_acumulado': 0,
            'total_tx_acumulado': 0,
            'inicio_contagem':    datetime.now().isoformat(),
        }

    def _salvar(self):
        try:
            os.makedirs(
                os.path.dirname(self._cfg_path),
                exist_ok=True
            )
            with open(self._cfg_path, 'w') as f:
                json.dump(
                    self._dados, f,
                    indent=2, ensure_ascii=False
                )
        except Exception as e:
            logger.error(f"monitor_rede salvar: {e}")

    def obter_status(self) -> dict:
        try:
            interfaces = self._listar_interfaces()
            conexoes   = self._listar_conexoes()
            trafico    = self._obter_trafico_interfaces()
            velocidade = self._calcular_velocidade(trafico)
            self._atualizar_acumulado(trafico)

            return {
                'interfaces':      interfaces,
                'conexoes':        conexoes,
                'trafico':         trafico,
                'velocidade':      velocidade,
                'total_rx':        self._dados.get(
                    'total_rx_acumulado', 0
                ),
                'total_tx':        self._dados.get(
                    'total_tx_acumulado', 0
                ),
                'inicio_contagem': self._dados.get(
                    'inicio_contagem', '--'
                ),
                'timestamp':       datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"monitor_rede obter_status: {e}")
            return {'erro': str(e)}

    def _listar_interfaces(self) -> list:
        try:
            r = executar_comando(
                'ip -o link show | '
                'awk -F": " \'{print $2}\'',
                timeout=5
            )
            if not r['sucesso']:
                return []

            interfaces = []
            for linha in r['saida'].splitlines():
                iface = linha.strip()
                if not iface or iface == 'lo':
                    continue
                if '@' in iface:
                    iface = iface.split('@')[0]

                # Status
                r_status = executar_comando(
                    f'ip link show {iface} 2>/dev/null',
                    timeout=3
                )
                status = 'down'
                if 'state UP' in r_status.get('saida', ''):
                    status = 'up'

                # IP
                r_ip = executar_comando(
                    f'ip -4 addr show {iface} 2>/dev/null | '
                    f'grep -oP "inet \\K[\\d.]+"',
                    timeout=3
                )
                ip = r_ip.get('saida', '').strip().split('\n')[0] \
                    if r_ip['sucesso'] else '--'

                # Tipo
                tipo = 'ethernet'
                if os.path.exists(f'/sys/class/net/{iface}/wireless'):
                    tipo = 'wifi'

                interfaces.append({
                    'nome':   iface,
                    'tipo':   tipo,
                    'status': status,
                    'ip':     ip,
                })

            return interfaces
        except Exception as e:
            logger.error(f"_listar_interfaces: {e}")
            return []

    def _listar_conexoes(self) -> dict:
        """
        CORRIGIDO: Lista conexões TCP/UDP estabelecidas
        """
        try:
            # TCP estabelecidas
            r_tcp = executar_comando(
                'ss -tn state established 2>/dev/null',
                timeout=10
            )

            # UDP (listening ou estabelecido)
            r_udp = executar_comando(
                'ss -un 2>/dev/null',
                timeout=10
            )

            conexoes = []

            # Processar TCP
            if r_tcp['sucesso']:
                for linha in r_tcp['saida'].splitlines()[1:]:  # Pular header
                    if not linha.strip():
                        continue
                    partes = linha.split()
                    if len(partes) >= 5:
                        conexoes.append({
                            'proto':   'TCP',
                            'local':   partes[3],
                            'remoto':  partes[4],
                            'estado':  'ESTABLISHED',
                        })

            # Processar UDP (apenas com tráfego)
            if r_udp['sucesso']:
                for linha in r_udp['saida'].splitlines()[1:]:
                    if not linha.strip():
                        continue
                    partes = linha.split()
                    if len(partes) >= 5:
                        # Apenas UDP com destino definido
                        if partes[4] != '*:*':
                            conexoes.append({
                                'proto':  'UDP',
                                'local':  partes[3],
                                'remoto': partes[4],
                                'estado': 'ACTIVE',
                            })

            return {
                'total':    len(conexoes),
                'conexoes': conexoes[:100],  # Limitar
            }
        except Exception as e:
            logger.error(f"_listar_conexoes: {e}")
            return {'total': 0, 'conexoes': []}

    def _obter_trafico_interfaces(self) -> dict:
        try:
            trafico = {}
            interfaces = self._listar_interfaces()

            for iface_info in interfaces:
                iface = iface_info['nome']
                try:
                    with open(
                        f'/sys/class/net/{iface}/statistics/rx_bytes'
                    ) as f:
                        rx = int(f.read().strip())
                    with open(
                        f'/sys/class/net/{iface}/statistics/tx_bytes'
                    ) as f:
                        tx = int(f.read().strip())

                    trafico[iface] = {
                        'rx_bytes': rx,
                        'tx_bytes': tx,
                        'rx_mb':    round(rx / 1024 / 1024, 2),
                        'tx_mb':    round(tx / 1024 / 1024, 2),
                    }
                except Exception:
                    pass

            return trafico
        except Exception as e:
            logger.error(f"_obter_trafico_interfaces: {e}")
            return {}

    def _calcular_velocidade(self, trafico_atual: dict) -> dict:
        velocidade = {}
        try:
            for iface, dados in trafico_atual.items():
                if iface not in self._anterior:
                    self._anterior[iface] = {
                        'rx': dados['rx_bytes'],
                        'tx': dados['tx_bytes'],
                        'ts': time.time(),
                    }
                    velocidade[iface] = {
                        'rx_kbs': 0,
                        'tx_kbs': 0,
                    }
                    continue

                delta_t = time.time() - self._anterior[iface]['ts']
                if delta_t < 0.1:
                    delta_t = 1

                delta_rx = dados['rx_bytes'] - self._anterior[iface]['rx']
                delta_tx = dados['tx_bytes'] - self._anterior[iface]['tx']

                rx_kbs = round((delta_rx / delta_t) / 1024, 2)
                tx_kbs = round((delta_tx / delta_t) / 1024, 2)

                velocidade[iface] = {
                    'rx_kbs': max(0, rx_kbs),
                    'tx_kbs': max(0, tx_kbs),
                }

                self._anterior[iface] = {
                    'rx': dados['rx_bytes'],
                    'tx': dados['tx_bytes'],
                    'ts': time.time(),
                }

            return velocidade
        except Exception as e:
            logger.error(f"_calcular_velocidade: {e}")
            return {}

    def _atualizar_acumulado(self, trafico: dict):
        try:
            total_rx = sum(
                d['rx_bytes'] for d in trafico.values()
            )
            total_tx = sum(
                d['tx_bytes'] for d in trafico.values()
            )

            if total_rx > self._dados.get('total_rx_acumulado', 0):
                self._dados['total_rx_acumulado'] = total_rx
            if total_tx > self._dados.get('total_tx_acumulado', 0):
                self._dados['total_tx_acumulado'] = total_tx

            self._salvar()
        except Exception as e:
            logger.error(f"_atualizar_acumulado: {e}")

    def resetar_contadores(self) -> dict:
        try:
            self._dados = {
                'total_rx_acumulado': 0,
                'total_tx_acumulado': 0,
                'inicio_contagem':    datetime.now().isoformat(),
            }
            self._anterior = {}
            self._salvar()
            return {
                'sucesso': True,
                'mensagem': 'Contadores resetados!'
            }
        except Exception as e:
            logger.error(f"resetar_contadores: {e}")
            return {'sucesso': False, 'erro': str(e)}
