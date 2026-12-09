# Direct LAN Mode

This document describes the direct LAN path used by `--source lan`. It is based
on a packet capture of the official Android app and a working decoder test
against a v31-firmware V380 device. Device IDs, IP addresses, passwords, and
capture artifacts are intentionally omitted.

## Scope

Direct LAN mode connects to the camera's TCP port 8800 and does not use the
V380 cloud/relay infrastructure. It needs:

- a camera reachable on the local network,
- the camera's device ID and password,
- TCP 8800 open between the decoder host and the camera.

UDP discovery is not required. `--ip <camera-ip>` is the reliable path; some
firmware does not answer the classic `NVDEVSEARCH` UDP probe at all.

## Handshake

All multi-byte integers below are little-endian. The camera uses several
independent TCP connections; closing one does not necessarily end the session.

### 1. Authentication: cmd 1167 / 1168

Open a TCP connection to the camera on port 8800 and send a 520-byte request:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | command `1167` |
| 4 | 4 | `120` (LAN login selector) |
| 8 | 1 | version marker (`0x1f`) |
| 9 | 4 | login sub-type (the decoder uses `1`; the Android app uses `10`) |
| 13 | 4 | device ID |
| 17 | 32 | ASCII timestamp (`YYYY-MM-DD HH:MM:SS`), optional |
| 49 | 32 | username (normally the device ID) |
| 81 | up to 64 | encrypted password |
| ... | | zero padding |

The password is encrypted with the legacy V380 password envelope; see
`GeneratePassword` in `src/V380Client.cs`.

The response is a 256-byte cmd `1168` buffer:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | command `1168` |
| 4 | 4 | login result: `1001` success, `1011` bad username, `1012` bad password, `1018` bad device ID |
| 8 | 4 | result value |
| 12 | 1 | device version |
| 13 | 4 | auth ticket |
| 17 | 4 | session ID |
| 21 | 1 | device type |
| 22 | 1 | camera type |
| 27 | 32 | camera domain (not needed for LAN) |
| 59 | 4 | device ID |
| 63 | 1 | channel count |
| 64 | ... | audio/PTZ/light capability bytes |

The auth ticket is required by the media login below. The username must be the
device/account ID in the normal cloud-provisioned case; using `admin` on a
provisioned device returns `1011`.

### 2. Optional prelogin: cmd 377 / 477

Open a separate TCP connection to port 8800 and send a 256-byte cmd `377`:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | command `377` |
| 4 | 4 | device ID |
| 8 | 4 | auth ticket |
| ... | | zero padding |

The camera replies with a 16-byte cmd `477`; result at offset 4 should be
`1001`. Close the connection after this exchange. The Android app performs this
prelogin before the media connection; without it some firmware answers the
media login but never starts the stream.

### 3. Media login: cmd 301 / 401

Open a new TCP connection to port 8800 and send a 256-byte cmd `301`:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | command `301` |
| 4 | 4 | device ID |
| 8 | 4 | reserved (`0`) |
| 12 | 2 | requested FPS (normally `20`) |
| 14 | 4 | auth ticket |
| 22 | 4 | audio: `4096` off, `4097` on |
| 26 | 4 | quality: `0` SD, `1` HD |
| 30 | 3 | app capability flags (`1,1,1` in the tested capture) |
| ... | | zero padding |

The camera can send a 6-byte zero ack before the response. Consume it if
present. The response is a 32-byte cmd `401`:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | command `401` |
| 4 | 4 | result (`1001` success) |
| 8 | 2 | negotiated FPS |
| 10 | 4 | width |
| 14 | 4 | height |
| 18 | 4 | max packet size |
| 22 | ... | audio parameters |

There is no separate 12-byte "go" message on this LAN path. Sending cmd `303`
immediately after `401` is important; waiting for a go message makes the camera
drop the session.

### 4. Stream start: cmd 303

Send a full 256-byte cmd `303` buffer:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | command `303` |
| 4 | 4 | stream-start token `0x3001` |
| ... | | zero padding |

The camera starts sending media immediately. The first bytes after cmd `303`
are a frame header, so do not try to read an "ack" here; doing so consumes the
first frame header and desynchronizes the parser.

### 5. Video frame format

Each fragment starts with a 12-byte header:

```
0x7f  type  channel  total_frames:u16  current_frame:u16  payload_len:u16  3 bytes
```

- `type` `0x00` = I-frame, `0x01` = P-frame (other types may appear).
- `total_frames` is the number of fragments in the assembled frame.
- `current_frame` counts fragments from zero.
- `payload_len` is the fragment payload length.

After reassembling the fragments of one video frame, skip the first 16 bytes
(the media header) before decrypting. The remaining payload uses the app's
legacy `media_data_decrypt` scheme: AES-128-ECB over 64 bytes of every 80-byte
block (the 16 bytes between blocks are not decrypted). The key is derived from
the auth ticket and the device's static tail; see `GenerateMediaKey` in
`src/V380Client.cs`.

Applying the 64/80-byte pattern from offset zero, or decrypting the 16-byte
media header as payload, produces H.264 data that decodes as garbage. Skipping
the media header first is required.

## Resolutions and streams

The tested v31 device exposes one channel and two quality settings:

| Quality | Resolution | FPS | Video | Audio |
|---|---|---:|---|---|
| `--quality sd` | 640x360 | 20 | H.264 | PCM A-law 8 kHz mono |
| `--quality hd` | 1280x720 | 20 | H.264 | PCM A-law 8 kHz mono |

`--channel` is available for multi-lens models, but the LAN 301 packet above
does not carry a channel field; on this firmware it does not select another
lens.

Two decoder instances can run in parallel (for example SD on one RTSP port and
HD on another); the camera accepted two simultaneous LAN sessions in a short
test. One decoder instance can serve multiple RTSP clients at its chosen
quality. Long-running multi-stream behavior has not been soak-tested.

## PTZ and ONVIF

The camera advertises PTZ support in the auth capability bytes (`ptz=1`; the
PTZ type byte varies by model). The decoder's ONVIF handler maps
`ContinuousMove`/`Stop` to the V380 16-byte `PTZ_*` commands sent on the live
stream.

Enable the web/ONVIF server with `--enable-onvif`. The HTTP port defaults to
8080; use `--http-port <port>` if it is already occupied. Relevant endpoints:

```
http://<host>:<http-port>/onvif/device_service
http://<host>:<http-port>/onvif/ptz_service
http://<host>:<http-port>/snapshot
```

PTZ hardware support is model-dependent. Test movement commands cautiously;
not every V380 device with a PTZ button in the app has motorized pan/tilt.

## Offline behavior

LAN mode makes no cloud, DNS, or HTTP calls. In `Program.cs`, dispatch/relay
lookups happen only for `--source cloud`; `--source lan` uses the configured
camera IP directly. Authentication, prelogin, media login, and media-key
derivation are all local to the camera connection.

Consequences:

- The decoder works on a LAN with no Internet access, provided the camera's
  local TCP 8800 service is reachable and its IP is known/stable. Use a DHCP
  reservation or a static camera address.
- If the WAN goes down after streaming starts, the existing decoder-to-camera
  TCP session is local and should continue. If the camera resets or drops the
  LAN socket, the decoder's reconnect loop performs the same LAN handshake
  again; no Internet is needed.
- A camera that refuses to bring up Wi-Fi/LAN until it reaches the cloud is a
  camera-firmware limitation, not a decoder requirement. Test cold-boot
  behavior for the specific model.
- If the path from the decoder to the NVR/RTSP client traverses the ISP (for
  example a WireGuard tunnel between sites), an ISP outage can still interrupt
  that leg even though the camera LAN stream is healthy.

## Minimal command

```bash
dotnet V380Decoder.dll \
  --id <device-id> \
  --username <device-id> \
  --password <password> \
  --source lan \
  --ip <camera-ip> \
  --output rtsp \
  --rtsp-port 8554 \
  --quality hd \
  --enable-onvif \
  --http-port 8080
```

Note that `--password` is a command-line argument and is therefore visible in
the process list on the host; use a protected service unit or wrapper in
production.

## Implementation map

- `LanPrelogin()` - cmd 377/477 prelogin.
- `ReceiveLanResponse()` - consumes the optional 6-byte ack and reads resp401.
- `StreamLogin()` - cmd 301/401 media login and key selection.
- `StartStream()` - cmd 303, 256-byte LAN buffer with token `0x3001`.
- `ReceiveFrames()` - 12-byte fragment parser and 16-byte media-header skip.
- `DecryptVideoFrame()` / `GenerateMediaKey()` - legacy AES-128-ECB 64/80
  media decryption.

Reference commit: `lan: match Android LAN capture (377 prelogin, 256B 303,
16B media header, 64/80 AES)`.
