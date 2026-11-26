#!/usr/bin/env python3
# /// script
# requires-python = ">=3.14"
# dependencies = [
#   "steam[client] @ git+https://github.com/detiam/steam_websocket.git@e00f4b547d1339a48195d2518845cccfa71ce669",
#   "requests[socks]>=2.32",
#   "tqdm>=4.67",
#   "pip_system_certs>=5.3",
# ]
# ///

import pip_system_certs.wrapt_requests; pip_system_certs.wrapt_requests.inject_truststore() # type: ignore

import os
import re
import sys
import vdf
import time
import lzma
import json
import shutil
import struct
import logging
import argparse
from tqdm import tqdm
from io import BytesIO
from pathlib import Path
from hashlib import file_digest
from binascii import crc32, unhexlify
from zipfile import ZipFile
from heapq import heapify
from threading import Lock
from queue import PriorityQueue, Full
from dataclasses import dataclass, field, replace
from urllib3.util import parse_url, Url
from requests.adapters import HTTPAdapter
from concurrent.futures import ThreadPoolExecutor, Future, as_completed
from compression.zstd import decompress as ZSTD_uncompress

from steam.utils.web import make_requests_session, APIHost, DEFAULT_PARAMS

parser = argparse.ArgumentParser(
    add_help=True,
    description='Depot Downloader, write in Python.',
    epilog=f"Use Ctrl+C to cancel the download, double-tap to cancel all downloads. GIL: {sys._is_gil_enabled()}")

parser.add_argument('-r', '--retry', type=int, default=3,
    help='how many retries for downloading a chunk, default 3')
parser.add_argument('-t', '--thread', type=int, default=32,
    help='how many chunk downloading in parallel, default 32')
parser.add_argument('-i', '--integrity', action='store_true', dest='verify_integrity',
    help='verify the integrity of downloaded files')
parser.add_argument('-o', '--output', type=str,
    help='where the downloaded file is saved, default to the directory named with app/depot id in the current directory')
parser.add_argument('-d', '--delete', action='store_true', dest='delete_unmatched',
    help='delete files that are in the output directory but not in the manifest')
parser.add_argument('-p', '--pattern', type=str, dest='regex_pattern', default='',
    help='regex pattern to match the file path, only matched files will be downloaded')
parser.add_argument('-log', '--level', type=str, default='INFO',
    help=f'available: {list(logging._levelToName.values())}')

auth_group = parser.add_argument_group('authentication options')
auth_group.add_argument('-l', '--login-anonymously', action='store_true',
    help='required for request cdn auth token')
auth_group.add_argument('-a', '--app-id', type=int, default=0,
    help='optional for request cdn auth token, and for the default output directory name')
auth_group.add_argument('-c', '--cell-id', type=int, default=0,
    help='the overridden CellID of the content server to download from')

conn_group = parser.add_argument_group('connection options')
conn_group.add_argument('-u', '--api-host', type=str, default='Public',
    help=f'available: {APIHost._member_names_} or a custom string')
conn_group.add_argument('-s', '--server', type=str, dest='server_list', action='append', nargs='?',
    help='custom content server(cdn) list, can be set multiple times or separated by commas(,)')
conn_group.add_argument('-m', '--max-servers', type=int, default=20,
    help='how many content server can be obtained and used at most')
conn_group.add_argument('--use-http', action='store_true',
    help='use HTTP for connection')
conn_group.add_argument('--use-websocket', action='store_true',
    help='use WEBSOCKET for connection')

subparsers = parser.add_subparsers(dest='command', required=True,
    help='command')

app_parser = subparsers.add_parser('app')
app_parser.add_argument('-p', '--app-path', type=str, required=True)

depot_parser = subparsers.add_parser('depot')
depot_parser.add_argument('-m', '--manifest-path', type=str, dest='manifest_path_list', action='extend', nargs='+', required=True)
depot_parser.add_argument('-k', '--depot-key', type=str, dest='depot_key_list', action='extend', nargs='+', required=True)

args = parser.parse_args()

DEFAULT_PARAMS['https'] = not args.use_http

try:
    DEFAULT_PARAMS['apihost'] = APIHost[args.api_host].value
except:
    DEFAULT_PARAMS['apihost'] = args.api_host

# China apihost only support websocket
if DEFAULT_PARAMS['apihost'] == APIHost.China.value:
    args.use_websocket = True

from steam.enums import EResult
from steam.exceptions import SteamError
from steam.webapi import get as webapi_get
from steam.client import SteamClient
from steam.client.cdn import CDNClient
from steam.core.connection import WebsocketConnection
from steam.core.manifest import DepotManifest, DepotFile
from steam.core.crypto import symmetric_decrypt

if sys.platform == 'win32':
    from signal import signal, SIGINT, SIGTERM, SIGBREAK

    def _interrupt_handler(signum, frame):
        raise KeyboardInterrupt

    for sig in (
        SIGINT,
        SIGTERM,
        SIGBREAK
    ):
        signal(sig, _interrupt_handler)
else:
    import atexit
    import termios

    fd = sys.stdin.fileno()
    original_settings = termios.tcgetattr(fd)
    new_settings = termios.tcgetattr(fd)
    new_settings[3] &= ~termios.ECHOCTL
    termios.tcsetattr(fd, termios.TCSANOW, new_settings)
    def restore_terminal():
        termios.tcsetattr(fd, termios.TCSANOW, original_settings)
    atexit.register(restore_terminal)

class FileDownload:
    def __init__(self, depot_downloader:DepotDownloader, depot_file:DepotFile, save_path=None):
        self.depot_downloader = depot_downloader
        verify_integrity = self.depot_downloader.verify_integrity
        chunk_dict = self.depot_downloader.chunk_dict
        self.log = self.depot_downloader.log
        self.depot_file = depot_file
        self.depot_id = self.depot_file.manifest.depot_id
        filename = Path(depot_file.filename)
        self.file_path:Path = (save_path or self.depot_downloader.save_path) / filename

        if depot_file.is_file:
            if self.file_path.exists():
                if verify_integrity:
                    self.log.debug(f"Verifying integrity of {filename}...")
                    if depot_file.size and file_digest(self.file_path.open('rb'), 'sha1').digest() != depot_file.sha_content:
                        self.log.warning(f"File '{self.file_path}' exists but integrity check failed, redownloading.")
                        chunk_dict[filename.as_posix()] = []

                if self.file_path.stat().st_size != depot_file.size:
                    with self.file_path.open("rb+") as file:
                        file.truncate(depot_file.size)
            else:
                chunk_dict[filename.as_posix()] = []

                if not self.file_path.parent.exists():
                    self.file_path.parent.mkdir(parents=True, exist_ok=True)

                with self.file_path.open("wb") as file:
                    if hasattr(os, 'posix_fallocate') and depot_file.size >= 1024 ** 3:
                        os.posix_fallocate(file.fileno(), 0, depot_file.size)
                    else:
                        file.truncate(depot_file.size)

        elif depot_file.is_directory:
            self.file_path.mkdir(parents=True, exist_ok=True)

        elif depot_file.is_symlink:
            if self.file_path.exists():
                self.file_path.unlink()

            linktarget = Path(depot_file.linktarget)
            self.file_path.symlink_to(
                linktarget.as_posix(),
                target_is_directory=True if linktarget.is_dir() else False)

        if depot_file.is_executable:
            self.file_path.chmod(self.file_path.stat().st_mode | 0o111)  # Add execute permissions

        if filename.as_posix() not in chunk_dict:
            chunk_dict[filename.as_posix()] = []

    def download_file_and_save(self):
        for chunk in self.depot_file.chunks:
            self.download_chunk_and_save(chunk, self.depot_downloader.retry_num)

    def download_chunk_and_save(self, chunk, max_attempts=3):
        chunk_id = chunk.sha.hex()
        self.depot_downloader.tqdm.set_postfix_str(
            self.file_path.as_posix()[-(shutil.get_terminal_size().columns // 4):])
        data = self.get_chunk(chunk_id, max_attempts)
        with self.file_path.open('rb+') as file:
            file.seek(chunk.offset, 0)
            file.write(data)

    def get_chunk(self, chunk_id, max_attempts=3):
        cs = self.depot_downloader.get_content_server()

        for attempt in range(max_attempts):
            path = f'/depot/{self.depot_id}/chunk/{chunk_id}'
            try:
                resp = self.depot_downloader.web.get(cs.parsed_url._replace(path=path).url, timeout=10)

                if resp.ok:
                    data = symmetric_decrypt(resp.content, self.depot_downloader.depot_key)

                    if data[:2] == b'VZ':
                        if data[-2:] != b'zv':
                            raise SteamError("%s %s VZ: Invalid footer: %s" % (self.file_path, chunk_id, repr(data[-2:])))
                        if data[2:3] != b'a':
                            raise SteamError("%s %s VZ: Invalid version: %s" % (self.file_path, chunk_id, repr(data[2:3])))

                        vzfilter = lzma._decode_filter_properties(lzma.FILTER_LZMA1, data[7:12]) # type: ignore[reportAttributeAccessIssue]
                        vzdec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[vzfilter])
                        checksum, decompressed_size = struct.unpack_from('<II', data, -10)
                        # decompress_size is needed since lzma will sometime produce longer output
                        # [12:-9] is need as sometimes lzma will produce shorter output
                        # together they get us the right data
                        data = vzdec.decompress(data[12:-9])[:decompressed_size]
                        if crc32(data) != checksum:
                            raise SteamError("%s %s VZ: CRC32 checksum doesn't match for decompressed data" % (self.file_path, chunk_id))
                    elif data[:3] == b'VSZ':
                        if data[-3:] != b'zsv':
                            raise SteamError("%s %s VSZ: Invalid footer: %s" % (self.file_path, chunk_id, repr(data[-2:])))
                        if data[3:4] != b'a':
                            raise SteamError("%s %s VSZ: Invalid version: %s" % (self.file_path, chunk_id, repr(data[2:3])))

                        #crc32_header = struct.unpack_from('<I', data, 4)[0]
                        crc32_footer, decompressed_size = struct.unpack_from('<II', data, -15)
                        data = ZSTD_uncompress(data[8 : -15])[:decompressed_size]
                        if crc32(data) != crc32_footer:
                            raise SteamError("%s %s VSZ: CRC32 checksum doesn't match for decompressed data" % (self.file_path, chunk_id))
                    else:
                        with ZipFile(BytesIO(data)) as zf:
                            data = zf.read(zf.filelist[0])

                    return data
                elif 400 <= resp.status_code < 500:
                    raise SteamError(f'{cs.parsed_url.host}: {resp}', EResult.BadResponse)
            except Exception as exp:
                self.log.debug("%s %s Request error (attempt %d/%d): %s",
                             self.file_path, chunk_id, attempt+1, max_attempts, exp)

                if attempt == max_attempts - 1:
                    raise SteamError(f"Chunk {chunk_id} failed after {max_attempts} attempts, {exp}")

            self.depot_downloader.remove_content_server(cs)
            time.sleep(1)  # Add a delay before retrying
            # Get a new server for the next attempt
            cs = self.depot_downloader.get_content_server()

        raise RuntimeError


@dataclass(frozen=True, order=True)
class ContentServer:
    """ContentServer class
    Attributes:
        query_expiration_time (int): Unix time, The expiration data of the cdn auth token/parsed_url query part.
        parsed_url (Url): The parsed URL of the content server, _replace() path when using.
        raw_dict (dict[str, str|int|float]): The raw api response.
    """
    priority: int = field(init=False)
    query_expiration_time:int
    parsed_url:Url
    raw_dict:dict[str, str|int|float] = field(compare=False)

    def __str__(self):
        return self.parsed_url.url

    def __post_init__(self):
        object.__setattr__(self, 'priority', self.raw_dict['priority_class'])

    def replace_query(self, query:str, expiration_time:int=0):
        return replace(self, query_expiration_time=expiration_time, parsed_url=self.parsed_url._replace(query=query))

    replace_token = replace_query

    @classmethod
    def from_dict(cls, server:dict[str, str|int|float]):
        return cls(
            query_expiration_time=0,
            parsed_url=Url(
                scheme='http' if server['https_support'] == 'unavailable' else 'https',
                host=server['host']),
            raw_dict=server
        )

    @classmethod
    def from_str(cls, server_str:str, priority:int=0):
        parsed_url = parse_url(server_str)
        return cls(
            query_expiration_time=0,
            parsed_url=parsed_url,
            raw_dict={
                'host': parsed_url.host,
                'vhost': parsed_url.host,
                'https_support': 'unavailable' if parsed_url.scheme == 'http' else 'mandatory',
                'priority_class': priority
            }
        )

class TqdmLoggingHandler(logging.Handler):
    def __init__(self, format_str=None):
        super().__init__()
        if format_str:
            self.setFormatter(logging.Formatter(format_str))

    def emit(self, record):
        msg = self.format(record)
        tqdm.write(msg)

class DepotDownloader:
    def __init__(self, manifest: DepotManifest, depot_key: bytes, *,
                 app_id=0,
                 cell_id=0,
                 thread_num=32,
                 retry_num=3,
                 max_servers=20,
                 cdn_client:CDNClient|None=None,
                 custom_servers:list[str]=[],
                 save_path:Path|str|None=None,
                 verify_integrity=False,
                 level=logging.INFO):

        self.chunk_dict_lock = Lock()
        self.manifest = manifest
        self.depot_id = self.manifest.depot_id
        self.depot_key = depot_key
        self.manifest.decrypt_filenames(self.depot_key)
        self.verify_integrity = verify_integrity
        self.cdn = cdn_client
        self.app_id = app_id
        self.cell_id = cell_id
        self.retry_num = retry_num
        self.thread_num = int(thread_num)
        self.max_servers = int(max_servers)
        self.log = logging.getLogger(self.__class__.__name__)
        logging.basicConfig(format='%(levelname)s: %(message)s',
                            level=level,
                            handlers=[TqdmLoggingHandler()])
        self.chunk_dict_path = self._get_chunk_saves()
        self.save_path = Path(save_path) if save_path else Path(str(self.depot_id))
        try:
            with self.chunk_dict_lock, self.chunk_dict_path.open(encoding='utf-8') as f:
                self.chunk_dict:dict = json.load(f)
        except json.decoder.JSONDecodeError:
            self.chunk_dict = dict()
        self.web = make_requests_session()
        self.web.headers['Cache-Control'] = 'no-cache'
        adapters = HTTPAdapter(self.max_servers, self.thread_num, 0, True)
        self.web.mount('http://', adapters)
        self.web.mount('https://', adapters)
        self.servers:PriorityQueue[ContentServer] = PriorityQueue()
        for i, server_url in enumerate(map(str, reversed(custom_servers)), start=1):
            self.servers.put(ContentServer.from_str(server_url, priority=-i))
        self.fetch_content_server(cell_id)
        self.tqdm = tqdm(
            total=self.manifest.size_original,
            desc=f'Depot {self.depot_id}',
            unit='B', unit_scale=True, leave=False)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def close(self):
        self.tqdm.close()
        self.web.close()

    def _get_chunk_saves(self):
        matching_files = [p for p in Path.cwd().glob(f'{self.depot_id} - *%.json') if p.is_file()]
        matching_files.sort(key=lambda x: x.stat().st_mtime)
        chunk_saves = None
        if matching_files:
            chunk_saves = matching_files.pop()
            for file in matching_files:
                file.unlink()

        if not chunk_saves:
            chunk_saves = Path(f'{self.depot_id} - 0%.json')
            chunk_saves.touch()

        return chunk_saves

    def fetch_content_server(self, cell_id=0):
        if self.servers.empty():
            try:
                resp = webapi_get('IContentServerDirectoryService', 'GetServersForSteamPipe',
                                  params={'cell_id': cell_id, 'max_servers': self.max_servers})
                if not isinstance(resp, dict):
                    raise ValueError(f"Not dict: {resp}")
                content_servers = resp['response']['servers']
                content_servers.sort(key=lambda x: (x['type'] != 'CDN', x['priority_class']))
            except Exception:
                raise

            for server in filter(lambda x: not (
                x['type'] == 'OpenCache' or x.get('steam_china_only', False)
            ), content_servers):
                # num of how many cdn auth token server can be used seems, we only use one at same time so it's ignored
                #if self.servers.maxsize == 0:
                #    self.servers.maxsize = server.get('num_entries_in_client_list', 0)
                try:
                    self.servers.put_nowait(ContentServer.from_dict(server))
                except Full:
                    pass

                self.log.debug('Appended server: ' + server['host'])


    def remove_content_server(self, cs:ContentServer) -> bool:
        with self.servers.mutex:
            try:
                self.servers.queue.remove(cs)
            except ValueError:
                return False # For threading

            heapify(self.servers.queue)

            self.servers.unfinished_tasks -= 1
            if self.servers.unfinished_tasks == 0:
                self.servers.all_tasks_done.notify_all()

            self.servers.not_full.notify()

        self.log.debug(f'Removed server: {cs.parsed_url.host}')
        return True

    def get_content_server(self) -> ContentServer:
        cs: ContentServer

        while True:
            if not self.servers._qsize():
                raise SteamError("No content server")
            cs = self.servers.queue[0]

            if self.cdn and cs.parsed_url.query is None:
                self.remove_content_server(cs)
                try:
                    msg = self.cdn.get_cdn_auth_token(self.depot_id, cs.parsed_url.host, self.app_id)
                    cs = cs.replace_token(msg.token, msg.expiration_time)
                    break
                except Exception as e:
                    if isinstance(e, SteamError) and e.eresult == EResult.Fail: # Fail means token unneeded seems
                        cs = cs.replace_token('')
                        break
                    else:
                        self.log.warning(f'{e}')
            else:
                return cs

        self.servers.put(cs)
        self.log.info('Updated server token: ' + cs.parsed_url.host)
        return cs

    def discard_paths_in_manifest(self, paths_in_dir:set[str]=set()):
        for depot_file in self.manifest:
            posix_filename = Path(depot_file.filename).as_posix()
            paths_in_dir.discard(posix_filename)

    def download(self, pattern:str='', paths_in_dir:set[str]=set()):
        executor = ThreadPoolExecutor(max_workers=self.thread_num)
        try:
            compiled_pattern = re.compile(pattern)
            futures:list[Future] = []

            for depot_file in self.manifest:
                #depot_file.chunks.sort(key=lambda x: x.offset)
                posix_filename = Path(depot_file.filename).as_posix()
                paths_in_dir.discard(posix_filename)
                if pattern and not compiled_pattern.search(posix_filename): continue

                if posix_filename in self.chunk_dict:
                    self.tqdm.set_postfix_str(
                        posix_filename[-(shutil.get_terminal_size().columns // 4):])

                file_downloader = FileDownload(self, depot_file)

                for chunk in depot_file.chunks:
                    chunk_key = f'{chunk.offset}_{chunk.sha.hex()}'

                    if chunk_key in self.chunk_dict.get(posix_filename, {}):
                        self.tqdm.update(chunk.cb_original)
                    else:
                        future = executor.submit(
                            file_downloader.download_chunk_and_save,
                            chunk,
                            self.retry_num
                        )

                        future.add_done_callback(
                            lambda f, ck=chunk_key, cb=chunk.cb_original, path=posix_filename:
                                self._handle_chunk_result(f, ck, cb, path)
                        )

                        futures.append(future)

            for f in as_completed(futures):
                _ = f.result()
        except KeyboardInterrupt:
            tqdm.write(f'Depot {self.depot_id}: cancelled; this needs up to 10 seconds for all connections to close.')
            self.discard_paths_in_manifest(paths_in_dir)
        except Exception:
            tqdm.write(f'Depot {self.depot_id}: failed')
            raise
        else:
            elapsed = self.tqdm.format_dict["elapsed"]
            tqdm.write(f'Depot {self.depot_id}: completed in {elapsed:.2f}s; saved to "{self.save_path.absolute().as_uri()}"')
        finally:
            try:
                executor.shutdown(cancel_futures=True)
                self.tqdm.clear()
                with self.chunk_dict_lock:
                    self.save_chunk_dict()
            except KeyboardInterrupt:
                pass
            #time.sleep(1) # wait for another KeyboardInterrupt to cancell all download

    def _handle_chunk_result(self, future:Future, chunk_key, chunk_size, path:str):
        if future.cancelled() or future.exception() is not None:
            return
        self.tqdm.update(chunk_size)
        with self.chunk_dict_lock:
            self.chunk_dict[path].append(chunk_key)
            percentage = int(round(self.tqdm.n / self.tqdm.total * 100))
            new_name = f"{self.depot_id} - {percentage}%.json"
            if self.chunk_dict_path.name != new_name:
                self.save_chunk_dict()
                self.chunk_dict_path = self.chunk_dict_path.replace(
                    self.chunk_dict_path.with_name(new_name))

    def save_chunk_dict(self):
        try:
            chunk_dict_for_save = self.chunk_dict.copy()
            with self.chunk_dict_path.open('r+', encoding='utf-8') as f:
                json.dump(chunk_dict_for_save, f)
                f.truncate()
        except KeyboardInterrupt:
            pass

def main(new_args=None):
    global args
    if new_args:
        args = parser.parse_args(new_args)

    manifests:list[DepotManifest] = []
    depot_keys:dict[int,bytes] = {}

    separate_save_path = False
    paths_in_dir:set[str] = set()
    save_path = Path(args.output) if args.output else Path() / str(args.app_id) if args.app_id else None
    if save_path is None:
        separate_save_path = True
    else:
        paths_in_dir = {
            f.relative_to(save_path).as_posix()
            for f in save_path.rglob('*')
        }

    if args.command == 'app':
        path = Path(args.app_path)
        if not path.is_dir():
            raise NotADirectoryError(path)
        for file in path.iterdir():
            if file.is_file():
                if file.suffix == '.manifest':
                    manifests.append(DepotManifest(file.read_bytes()))
                elif file.suffix == '.vdf':
                    with file.open() as f:
                        d = vdf.load(f)
                    depots = d['depots']
                    for depot_id in depots:
                        depot_key = depots[depot_id]['DecryptionKey']
                        depot_keys[int(depot_id)] = unhexlify(depot_key)
    elif args.command == 'depot':
        for manifest_path, depot_key in zip(args.manifest_path_list, args.depot_key_list):
            manifest = DepotManifest(Path(manifest_path).read_bytes())
            manifests.append(manifest)
            depot_keys[manifest.depot_id] = unhexlify(depot_key)

    servers:list[str] = list()
    if args.server_list:
        for server in args.server_list:
            server = str(server)
            servers.extend(server.split(','))

    cdn = None
    if args.login_anonymously:
        client = SteamClient()
        if args.use_websocket:
            client.connection = WebsocketConnection()
        result = client.anonymous_login()
        if result != EResult.OK:
            raise SteamError(f'Login failure reason: {result.__repr__()}')
        cdn = CDNClient(client)

    # show extra files that are not in the manifest
    def resolve_extra_files(extra_files:set[str], save_path:Path) -> str:
        if args.regex_pattern:
            return ''
        elif len(extra_files) > 0:
            msg = '\n'
            for path in sorted(extra_files, key=lambda p: len(Path(p).parts), reverse=True):
                msg += path
                msg += ' '
                if args.delete_unmatched:
                    path = save_path / path
                    if path.is_symlink() or path.is_file():
                        path.unlink()
                    elif path.is_dir():
                        path.rmdir()

            msg += (f"\n\n{len(extra_files)} {"entity" if len(extra_files) == 1 else "entities"} inside '{save_path}' {'deleted!' if args.delete_unmatched else 'that are not found in the manifest!'}\n")
            return msg
        else:
            return ''

    for manifest in manifests:
        depot_key = depot_keys[manifest.depot_id]
        if separate_save_path:
            save_path = Path(str(manifest.depot_id))
            paths_in_dir = {
                f.relative_to(save_path).as_posix()
                for f in save_path.rglob('*')
            }
        with DepotDownloader(
            manifest, depot_key,
            cdn_client=cdn,
            thread_num=args.thread,
            save_path=save_path,
            custom_servers=servers,
            level=args.level,
            retry_num=args.retry,
            max_servers=args.max_servers,
            app_id=args.app_id,
            cell_id=args.cell_id,
            verify_integrity=args.verify_integrity) as d:
            d.download(args.regex_pattern, paths_in_dir)
        if save_path and separate_save_path:
            tqdm.write(resolve_extra_files(paths_in_dir, save_path), end='')
    if save_path and not separate_save_path:
        tqdm.write('All downloads completed')
        tqdm.write(resolve_extra_files(paths_in_dir, save_path), end='')

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        tqdm.write('All downloads cancelled')
