#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RAM Disk Manager - RRFS Proteção OS

Move para a RAM (tmpfs) o que é temporário, reduzindo escritas no SSD/HD:
  - /tmp              (nosuid,nodev,noexec  | modo programador: sem noexec)
  - /var/tmp
  - ~/.cache de cada usuário (permissões 0700, dono correto)
  - journald: grava em lote (menos escritas) ou 100% na RAM (opcional)
  - sysctl: menos escrita em disco, menos swap

REGRAS DE SEGURANÇA DESTE MÓDULO
  1. ANTES de aplicar, verifica se o alvo já é tmpfs (Debian 13 já monta
     /tmp em RAM via tmp.mount). Se já for, NÃO duplica: só endurece as
     opções (nosuid,nodev,noexec) por um drop-in do systemd.
  2. Se o administrador já escreveu uma linha própria no /etc/fstab para
     o alvo, o módulo NÃO mexe nela.
  3. Tudo que o módulo escreve no /etc/fstab fica entre marcas
     (RRFS RAMDISK) e é removido por completo em reverter().
  4. Nunca monta tmpfs "por cima" de /tmp ou ~/.cache com o desktop
     rodando (sockets do X11/KDE sumiriam). Montagens novas valem no
     PRÓXIMO BOOT. Nada é apagado: os dados antigos em disco só ficam
     escondidos e voltam se o RAM disk for revertido.
  5. fstab: backup do original, escrita atômica e validação.
  6. Opção 'nofail' em tudo: um problema aqui nunca impede o boot.
"""

import os
import re
import shutil
import logging
import threading
from datetime import datetime

from modulos.utils import (
    executar_comando,
    obter_usuarios_sistema,
    ram_total_mb,
    escrever_arquivo,
    salvar_json,
    ler_arquivo,
)

import json

logger = logging.getLogger('RRFS.Ramdisk')

MARCA_INI = '# >>> RRFS RAMDISK (gerenciado automaticamente - nao edite) >>>'
MARCA_FIM = '# <<< RRFS RAMDISK <<<'

FS_CRIPTOGRAFADOS = ('ecryptfs', 'fuse', 'fuse.gocryptfs', 'fuse.encfs')


class RamdiskManager:

    FSTAB          = '/etc/fstab'
    DROPIN_TMP     = '/etc/systemd/system/tmp.mount.d/rrfs-ramdisk.conf'
    DROPIN_JOURNAL = '/etc/systemd/journald.conf.d/rrfs-ramdisk.conf'
    SYSCTL         = '/etc/sysctl.d/99-rrfs-escrita.conf'

    PADRAO = {
        'ativo':            True,   # autônomo: aplica sozinho
        'tmp':              True,
        'var_tmp':          True,
        'cache_usuarios':   True,
        # False = /tmp com noexec (máxima segurança)
        # True  = /tmp executável (necessário p/ compilar, npm, pip,
        #         distrobox...). Mantém nosuid,nodev.
        'modo_programador': False,
        'journal_otimizar': True,   # grava journal em lote (menos escrita)
        'journal_volatil':  False,  # True = journal só na RAM (perde logs no reboot)
        'sysctl_escrita':   True,
        'excluir_usuarios': [],
        'aplicado_em':      '--',
        'pendente_reinicio': False,
    }

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'ramdisk_config.json'
        )
        self._bkp_dir  = os.path.join(base_dir, 'dados', 'backup')
        self._lock     = threading.Lock()
        self._config   = self._carregar()

    # ── Config ────────────────────────────────────────────

    def _carregar(self) -> dict:
        cfg = dict(self.PADRAO)
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    cfg.update(json.load(f))
        except Exception as e:
            logger.error(f"ramdisk carregar: {e}")
        return cfg

    def _salvar(self):
        salvar_json(self._cfg_path, self._config)

    # ════════════════════════════════════════════════════
    # DETECÇÃO
    # ════════════════════════════════════════════════════

    def _info_montagem(self, caminho: str):
        """
        Retorna (fstype, opcoes) se `caminho` é um ponto de montagem
        exato; None se for apenas uma pasta do sistema de arquivos pai.
        """
        r = executar_comando(
            ['findmnt', '-n', '-o', 'FSTYPE,OPTIONS', '-M', caminho],
            timeout=5
        )
        if not r['sucesso'] or not r['saida']:
            return None
        partes = r['saida'].split(None, 1)
        return (
            partes[0],
            partes[1] if len(partes) > 1 else ''
        )

    def _fstype_de(self, caminho: str) -> str:
        r = executar_comando(
            ['findmnt', '-n', '-o', 'FSTYPE', '--target', caminho],
            timeout=5
        )
        return r['saida'].strip() if r['sucesso'] else ''

    def _tmp_mount_unit_existe(self) -> bool:
        for p in (
            '/usr/lib/systemd/system/tmp.mount',
            '/lib/systemd/system/tmp.mount',
            '/etc/systemd/system/tmp.mount',
        ):
            if os.path.exists(p):
                return True
        return False

    # ── fstab ─────────────────────────────────────────────

    @staticmethod
    def _escapar(caminho: str) -> str:
        return caminho.replace('\\', '\\134').replace(' ', '\\040')

    @staticmethod
    def _desescapar(caminho: str) -> str:
        return caminho.replace('\\040', ' ').replace('\\134', '\\')

    def _ler_fstab(self) -> str:
        return ler_arquivo(self.FSTAB, '')

    def _separar_bloco(self, texto: str):
        """Retorna (texto_sem_bloco, linhas_do_bloco)."""
        saida, bloco, dentro = [], [], False
        for linha in texto.splitlines():
            if linha.strip() == MARCA_INI:
                dentro = True
                continue
            if linha.strip() == MARCA_FIM:
                dentro = False
                continue
            if dentro:
                bloco.append(linha)
            else:
                saida.append(linha)
        # remove linhas vazias finais
        while saida and not saida[-1].strip():
            saida.pop()
        return '\n'.join(saida) + ('\n' if saida else ''), bloco

    def _fstab_usuario_tem(self, texto_sem_bloco: str, alvo: str):
        """
        Linha do fstab (fora do bloco RRFS) que já define `alvo`.
        Retorna o campo fstype ou None.
        """
        for linha in texto_sem_bloco.splitlines():
            l = linha.strip()
            if not l or l.startswith('#'):
                continue
            campos = l.split()
            if len(campos) >= 3 and \
                    self._desescapar(campos[1]) == alvo:
                return campos[2]
        return None

    def _validar_linhas(self, linhas: list) -> bool:
        for l in linhas:
            l = l.strip()
            if not l or l.startswith('#'):
                continue
            if len(l.split()) != 6:
                logger.error(f"fstab: linha inválida: {l}")
                return False
        return True

    def _backup_fstab(self):
        try:
            os.makedirs(self._bkp_dir, exist_ok=True)
            orig = os.path.join(self._bkp_dir, 'fstab.original')
            if not os.path.exists(orig):
                shutil.copy2(self.FSTAB, orig)
                logger.info(f"Backup original do fstab: {orig}")
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            shutil.copy2(
                self.FSTAB,
                os.path.join(self._bkp_dir, f'fstab.{ts}')
            )
            # manter só os 5 mais recentes
            antigos = sorted(
                f for f in os.listdir(self._bkp_dir)
                if re.match(r'^fstab\.\d{8}_\d{6}$', f)
            )
            for f in antigos[:-5]:
                os.remove(os.path.join(self._bkp_dir, f))
        except Exception as e:
            logger.warning(f"backup fstab: {e}")

    def _gravar_fstab(self, base: str, linhas_bloco: list) -> bool:
        """Escreve fstab = base (sem bloco antigo) + bloco novo."""
        novo = base
        if linhas_bloco:
            if novo and not novo.endswith('\n'):
                novo += '\n'
            novo += '\n' + MARCA_INI + '\n'
            novo += '\n'.join(linhas_bloco) + '\n'
            novo += MARCA_FIM + '\n'
        atual = self._ler_fstab()
        if novo == atual:
            return False  # nada a mudar
        if not self._validar_linhas(linhas_bloco):
            raise ValueError('linhas de fstab inválidas')
        self._backup_fstab()
        if not escrever_arquivo(self.FSTAB, novo, 0o644):
            raise OSError('não foi possível gravar /etc/fstab')
        return True

    # ════════════════════════════════════════════════════
    # PLANEJAMENTO
    # ════════════════════════════════════════════════════

    def _tamanhos(self) -> dict:
        """Percentuais conforme a RAM (notebooks com pouca RAM = mais cautela)."""
        ram = ram_total_mb()
        if ram <= 4096:
            t, v, c = 35, 20, 20
        elif ram <= 8192:
            t, v, c = 50, 25, 25
        else:
            t, v, c = 50, 30, 25
        return {
            'ram_mb': ram,
            'tmp': t, 'var_tmp': v, 'cache': c,
        }

    def _planejar(self) -> list:
        """
        Decide o que fazer com cada alvo. Cada item:
          alvo, tipo (fstab|dropin|pulado), motivo, opcoes, fstab_linha
        """
        cfg = self._config
        tam = self._tamanhos()
        base, _ = self._separar_bloco(self._ler_fstab())
        plano = []

        exec_opt = '' if cfg['modo_programador'] else ',noexec'

        # ── /tmp ──────────────────────────────────────
        if cfg['tmp']:
            plano.append(self._planejar_tmp(
                '/tmp', tam['tmp'], exec_opt, base, dropin=True
            ))
        # ── /var/tmp ──────────────────────────────────
        if cfg['var_tmp']:
            plano.append(self._planejar_tmp(
                '/var/tmp', tam['var_tmp'], exec_opt, base,
                dropin=False
            ))
        # ── ~/.cache de cada usuário ──────────────────
        if cfg['cache_usuarios']:
            for u in obter_usuarios_sistema():
                if u['nome'] in cfg.get('excluir_usuarios', []):
                    continue
                plano.append(
                    self._planejar_cache(u, tam['cache'], base)
                )
        return plano

    def _planejar_tmp(self, alvo, pct, exec_opt, base, dropin):
        item = {
            'alvo': alvo, 'tipo': 'pulado',
            'motivo': '', 'opcoes': '', 'ja_em_ram': False,
        }
        mnt = self._info_montagem(alvo)
        fs_fstab = self._fstab_usuario_tem(base, alvo)
        opcoes = (
            f'rw,nosuid,nodev{exec_opt},mode=1777,'
            f'size={pct}%,nofail'
        )

        if mnt and mnt[0] == 'tmpfs':
            item['ja_em_ram'] = True

        # Linha escrita pelo administrador: respeitar
        if fs_fstab is not None:
            item['motivo'] = (
                f'já definido manualmente no /etc/fstab ({fs_fstab}) '
                f'- não alterado'
            )
            return item

        # Já é tmpfs (ex.: Debian 13 tmp.mount)
        if mnt and mnt[0] == 'tmpfs':
            if dropin and self._tmp_mount_unit_existe():
                item['tipo'] = 'dropin'
                item['opcoes'] = (
                    f'mode=1777,strictatime,nosuid,nodev{exec_opt},'
                    f'size={pct}%'
                )
                item['motivo'] = (
                    'já está na RAM (tmp.mount) - apenas endurecendo opções'
                )
            else:
                item['motivo'] = 'já está na RAM - nada a fazer'
            return item

        # Ponto de montagem em outro FS (partição própria) -> não mexer
        if mnt and mnt[0] != 'tmpfs':
            item['motivo'] = (
                f'é uma partição própria ({mnt[0]}) - não alterado'
            )
            return item

        # Pasta comum no disco -> criar tmpfs
        item['tipo'] = 'fstab'
        item['opcoes'] = opcoes
        item['motivo'] = 'estava no disco - será movido para a RAM'
        item['fstab_linha'] = (
            f'tmpfs {self._escapar(alvo)} tmpfs {opcoes} 0 0'
        )
        return item

    def _planejar_cache(self, u, pct, base):
        alvo = os.path.join(u['home'], '.cache')
        item = {
            'alvo': alvo, 'tipo': 'pulado', 'usuario': u['nome'],
            'motivo': '', 'opcoes': '', 'ja_em_ram': False,
        }
        mnt = self._info_montagem(alvo)
        if mnt and mnt[0] == 'tmpfs':
            item['ja_em_ram'] = True
        fs_fstab = self._fstab_usuario_tem(base, alvo)
        if fs_fstab is not None:
            item['motivo'] = 'já definido no /etc/fstab - não alterado'
            return item
        if mnt:
            item['motivo'] = (
                'já está na RAM' if mnt[0] == 'tmpfs'
                else f'ponto de montagem existente ({mnt[0]})'
            )
            return item
        if os.path.islink(alvo):
            item['motivo'] = '.cache é um link simbólico - não alterado'
            return item
        if self._fstype_de(u['home']) in FS_CRIPTOGRAFADOS or \
                os.path.isdir(f"/home/.ecryptfs/{u['nome']}"):
            item['motivo'] = 'home criptografada - não alterado'
            return item

        opcoes = (
            f"rw,nosuid,nodev,mode=0700,uid={u['uid']},gid={u['gid']},"
            f"size={pct}%,nofail,x-systemd.mount-timeout=15"
        )
        item['tipo'] = 'fstab'
        item['opcoes'] = opcoes
        item['motivo'] = 'cache do usuário será movido para a RAM'
        item['fstab_linha'] = (
            f'tmpfs {self._escapar(alvo)} tmpfs {opcoes} 0 0'
        )
        item['uid'] = u['uid']
        item['gid'] = u['gid']
        return item

    # ════════════════════════════════════════════════════
    # APLICAR
    # ════════════════════════════════════════════════════

    def verificar_e_aplicar(self) -> dict:
        """Idempotente. Chamado no start e a cada verificação autônoma."""
        if not self._config.get('ativo', True):
            return {'sucesso': True, 'acoes': [],
                    'mensagem': 'RAM disk desativado'}
        return self.aplicar()

    def aplicar(self) -> dict:
        if not self._lock.acquire(blocking=False):
            return {'sucesso': False, 'erro': 'Operação em andamento'}
        acoes, avisos = [], []
        try:
            plano = self._planejar()
            linhas = []
            mudou_fstab = False

            for it in plano:
                if it['tipo'] == 'fstab':
                    linhas.append(it['fstab_linha'])
                    # garantir pasta com dono/permissão certos
                    self._garantir_pasta(it)

            base, bloco_atual = self._separar_bloco(self._ler_fstab())
            if self._gravar_fstab(base, linhas):
                mudou_fstab = True
                acoes.append(
                    f'fstab atualizado ({len(linhas)} entrada(s) RAM)'
                )

            # drop-in do tmp.mount (Debian 13)
            mudou_dropin = self._aplicar_dropin_tmp(plano, acoes)

            if mudou_fstab or mudou_dropin:
                executar_comando(['systemctl', 'daemon-reload'], timeout=20)

            # Relaxar noexec ao vivo é seguro; endurecer só no boot
            self._remount_relaxar_se_preciso(plano, acoes)

            # journald / sysctl
            self._aplicar_journal(acoes)
            self._aplicar_sysctl(acoes)

            novos = [
                it for it in plano
                if it['tipo'] in ('fstab', 'dropin')
                and not self._ativo_com_opcoes(it)
            ]
            pendente = bool(novos)
            self._config['pendente_reinicio'] = pendente
            if acoes:
                self._config['aplicado_em'] = \
                    datetime.now().strftime('%d/%m/%Y %H:%M')
            self._salvar()

            for it in plano:
                if it['tipo'] == 'pulado':
                    avisos.append(f"{it['alvo']}: {it['motivo']}")

            if acoes:
                logger.info(f"RAM disk: {acoes}")
            return {
                'sucesso': True,
                'acoes': acoes,
                'avisos': avisos,
                'pendente_reinicio': pendente,
                'mensagem': (
                    'RAM disk configurado. Reinicie para ativar '
                    'as novas montagens.' if pendente
                    else 'RAM disk em dia.'
                ),
            }
        except Exception as e:
            logger.error(f"ramdisk aplicar: {e}")
            return {'sucesso': False, 'erro': str(e), 'acoes': acoes}
        finally:
            self._lock.release()

    def _garantir_pasta(self, it):
        try:
            alvo = it['alvo']
            if not os.path.isdir(alvo):
                os.makedirs(alvo, exist_ok=True)
            if 'uid' in it:
                os.chown(alvo, it['uid'], it['gid'])
                os.chmod(alvo, 0o700)
        except Exception as e:
            logger.warning(f"ramdisk pasta {it.get('alvo')}: {e}")

    def _aplicar_dropin_tmp(self, plano, acoes) -> bool:
        item = next(
            (i for i in plano
             if i['alvo'] == '/tmp' and i['tipo'] == 'dropin'),
            None
        )
        if not item:
            # se não precisamos mais, remover drop-in antigo
            if os.path.exists(self.DROPIN_TMP) and \
                    not self._config.get('tmp', True):
                self._remover_arquivo(self.DROPIN_TMP)
                return True
            return False
        conteudo = (
            '# RRFS Proteção OS - endurece /tmp (já em RAM)\n'
            '[Mount]\n'
            f"Options={item['opcoes']}\n"
        )
        if ler_arquivo(self.DROPIN_TMP) == conteudo:
            return False
        if escrever_arquivo(self.DROPIN_TMP, conteudo, 0o644):
            acoes.append('/tmp: opções endurecidas (tmp.mount)')
            return True
        return False

    def _ativo_com_opcoes(self, it) -> bool:
        """True se a montagem atual já reflete o planejado."""
        mnt = self._info_montagem(it['alvo'])
        if not mnt or mnt[0] != 'tmpfs':
            return False
        atuais = set(mnt[1].split(','))
        for o in ('nosuid', 'nodev'):
            if o in it['opcoes'] and o not in atuais:
                return False
        if 'noexec' in it['opcoes'] and 'noexec' not in atuais:
            return False
        if 'noexec' not in it['opcoes'] and 'noexec' in atuais:
            return False
        return True

    def _remount_relaxar_se_preciso(self, plano, acoes):
        """Modo programador: tirar noexec de /tmp já montado, ao vivo."""
        for it in plano:
            if it['alvo'] not in ('/tmp', '/var/tmp'):
                continue
            if it['tipo'] not in ('fstab', 'dropin'):
                continue
            if 'noexec' in it.get('opcoes', ''):
                continue
            mnt = self._info_montagem(it['alvo'])
            if mnt and mnt[0] == 'tmpfs' and 'noexec' in mnt[1].split(','):
                r = executar_comando(
                    ['mount', '-o', 'remount,exec', it['alvo']],
                    timeout=10
                )
                if r['sucesso']:
                    acoes.append(f"{it['alvo']}: noexec removido (agora)")

    def _aplicar_journal(self, acoes):
        cfg = self._config
        if not (cfg.get('journal_otimizar') or cfg.get('journal_volatil')):
            if os.path.exists(self.DROPIN_JOURNAL):
                self._remover_arquivo(self.DROPIN_JOURNAL)
                executar_comando(
                    ['systemctl', 'restart', 'systemd-journald'], timeout=20
                )
                acoes.append('journald: configuração removida')
            return
        linhas = ['# RRFS Proteção OS - menos escrita em disco', '[Journal]']
        if cfg.get('journal_volatil'):
            linhas.append('Storage=volatile')
            linhas.append('RuntimeMaxUse=64M')
        else:
            linhas.append('SyncIntervalSec=5m')
            linhas.append('SystemMaxUse=200M')
        conteudo = '\n'.join(linhas) + '\n'
        if ler_arquivo(self.DROPIN_JOURNAL) != conteudo:
            if escrever_arquivo(self.DROPIN_JOURNAL, conteudo, 0o644):
                executar_comando(
                    ['systemctl', 'restart', 'systemd-journald'], timeout=20
                )
                acoes.append('journald ajustado')

    def _aplicar_sysctl(self, acoes):
        if not self._config.get('sysctl_escrita', True):
            if os.path.exists(self.SYSCTL):
                self._remover_arquivo(self.SYSCTL)
                acoes.append('sysctl: ajustes removidos (valem no reboot)')
            return
        conteudo = (
            '# RRFS Proteção OS - menos escrita em disco\n'
            'vm.swappiness=10\n'
            'vm.vfs_cache_pressure=50\n'
            'vm.dirty_writeback_centisecs=1500\n'
        )
        if ler_arquivo(self.SYSCTL) != conteudo:
            if escrever_arquivo(self.SYSCTL, conteudo, 0o644):
                executar_comando(
                    ['sysctl', '-q', '-p', self.SYSCTL], timeout=10
                )
                acoes.append('sysctl: ajustes de escrita aplicados')

    @staticmethod
    def _remover_arquivo(path):
        try:
            os.remove(path)
            d = os.path.dirname(path)
            if os.path.isdir(d) and not os.listdir(d) and \
                    d.endswith('.d'):
                os.rmdir(d)
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.warning(f"remover {path}: {e}")

    # ════════════════════════════════════════════════════
    # REVERTER (volta ao que era antes)
    # ════════════════════════════════════════════════════

    def reverter(self) -> dict:
        """
        Remove TUDO que este módulo criou. Os dados antigos em disco
        (escondidos pelas montagens) voltam a aparecer no próximo boot.
        """
        with self._lock:
            acoes = []
            try:
                base, bloco = self._separar_bloco(self._ler_fstab())
                if bloco:
                    self._gravar_fstab(base, [])
                    acoes.append('entradas RAM removidas do fstab')
                for p in (self.DROPIN_TMP, self.DROPIN_JOURNAL,
                          self.SYSCTL):
                    if os.path.exists(p):
                        self._remover_arquivo(p)
                        acoes.append(f'removido {p}')
                executar_comando(['systemctl', 'daemon-reload'], timeout=20)
                executar_comando(
                    ['systemctl', 'restart', 'systemd-journald'], timeout=20
                )
                executar_comando(['sysctl', '--system'], timeout=15)

                self._config['ativo'] = False
                self._config['pendente_reinicio'] = True
                self._salvar()
                return {
                    'sucesso': True, 'acoes': acoes,
                    'mensagem': (
                        'RAM disk revertido. Reinicie para voltar '
                        'ao estado anterior.'
                    ),
                }
            except Exception as e:
                logger.error(f"ramdisk reverter: {e}")
                return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # CONFIG / STATUS (usados pela página web)
    # ════════════════════════════════════════════════════

    def configurar(self, dados: dict) -> dict:
        try:
            booleans = (
                'ativo', 'tmp', 'var_tmp', 'cache_usuarios',
                'modo_programador', 'journal_otimizar',
                'journal_volatil', 'sysctl_escrita',
            )
            for k in booleans:
                if k in dados:
                    self._config[k] = bool(dados[k])
            if 'excluir_usuarios' in dados and \
                    isinstance(dados['excluir_usuarios'], list):
                self._config['excluir_usuarios'] = [
                    str(u) for u in dados['excluir_usuarios']
                ][:50]
            self._salvar()
            if self._config.get('ativo', True):
                return self.aplicar()
            return self.reverter()
        except Exception as e:
            logger.error(f"ramdisk configurar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    @staticmethod
    def _memoria() -> dict:
        """Memória do sistema (para o painel)."""
        total = disp = 0
        for l in ler_arquivo('/proc/meminfo', '').splitlines():
            if l.startswith('MemTotal:'):
                total = int(l.split()[1]) // 1024
            elif l.startswith('MemAvailable:'):
                disp = int(l.split()[1]) // 1024
        usada = max(total - disp, 0)
        return {
            'total_mb': total, 'usada_mb': usada,
            'percentual': round(usada / total * 100, 1) if total else 0.0,
        }

    def obter_status(self) -> dict:
        try:
            plano = self._planejar()
            alvos = []
            for it in plano:
                mnt = self._info_montagem(it['alvo'])
                uso = None
                if mnt and mnt[0] == 'tmpfs':
                    try:
                        du = shutil.disk_usage(it['alvo'])
                        uso = {
                            'total_mb': du.total // 1048576,
                            'usado_mb': du.used // 1048576,
                            'percentual': round(
                                du.used / du.total * 100, 1
                            ) if du.total else 0.0,
                        }
                    except Exception:
                        pass
                alvos.append({
                    'alvo':      it['alvo'],
                    'usuario':   it.get('usuario', ''),
                    'acao':      it['tipo'],
                    'motivo':    it['motivo'],
                    'em_ram_agora': bool(mnt and mnt[0] == 'tmpfs'),
                    'opcoes_atuais': mnt[1] if mnt else '',
                    'uso':       uso,
                })
            return {
                'config':  {k: self._config.get(k) for k in self.PADRAO},
                'ram_mb':  self._tamanhos()['ram_mb'],
                'memoria': self._memoria(),
                'total_em_ram_mb': sum(
                    a['uso']['usado_mb'] for a in alvos if a.get('uso')
                ),
                'alvos':   alvos,
                'pendente_reinicio': self._config.get(
                    'pendente_reinicio', False
                ),
                'aplicado_em': self._config.get('aplicado_em', '--'),
                'timestamp': datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"ramdisk obter_status: {e}")
            return {'erro': str(e), 'alvos': []}
