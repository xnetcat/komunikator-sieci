# Architektura Sieciowa Komunikatora v2

## Spis treści

1. [Przegląd architektury](#przegląd-architektury)
2. [Protokoły komunikacji](#protokoły-komunikacji)
3. [WebSocket - komunikacja klient-serwer](#websocket---komunikacja-klient-serwer)
4. [P2P TCP - sieć mesh](#p2p-tcp---sieć-mesh)
5. [UDP - komunikacja czasu rzeczywistego](#udp---komunikacja-czasu-rzeczywistego)
6. [Odkrywanie węzłów](#odkrywanie-węzłów)
7. [Transfer plików](#transfer-plików)
8. [Szyfrowanie end-to-end](#szyfrowanie-end-to-end)
9. [Rozmowy głosowe i wideo](#rozmowy-głosowe-i-wideo)

---

## Przegląd architektury

Komunikator v2 wykorzystuje hybrydową architekturę sieciową łączącą:

```
┌─────────────────────────────────────────────────────────────────┐
│                    Frontend React (Przeglądarka)                │
│              WebSocket + WebRTC (dla połączeń A/V)              │
└─────────────────────────┬───────────────────────────────────────┘
                          │ WebSocket (JSON)
┌─────────────────────────▼───────────────────────────────────────┐
│                      Backend Rust (Axum)                        │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐  │
│  │  WebSocket  │  │   HTTP API  │  │    P2P TCP/UDP          │  │
│  │   Serwer    │  │  (pliki)    │  │    Sieć Mesh            │  │
│  └─────────────┘  └─────────────┘  └─────────────────────────┘  │
│                          │                                      │
│                    ┌─────▼─────┐                                │
│                    │  SQLite   │                                │
│                    │   (baza)  │                                │
│                    └───────────┘                                │
└─────────────────────────────────────────────────────────────────┘
```

### Warstwy komunikacji:

1. **WebSocket (klient ↔ serwer)**: Główny kanał dla wiadomości czatowych
2. **HTTP REST (klient ↔ serwer)**: Upload/download plików, uwierzytelnianie
3. **P2P TCP (serwer ↔ serwer)**: Przekazywanie wiadomości między węzłami
4. **UDP Broadcast (serwer ↔ serwer)**: Odkrywanie węzłów w sieci LAN
5. **WebRTC (klient ↔ klient)**: Połączenia głosowe i wideo

---

## Protokoły komunikacji

### Format wiadomości - Envelope (Koperta)

Wszystkie wiadomości są opakowane w jednolitą strukturę JSON:

```json
{
  "id": "uuid-v4",           // Unikalny identyfikator wiadomości
  "type": "chat_message",    // Typ wiadomości
  "ts": "2024-01-15T10:30:00Z", // Znacznik czasu ISO 8601
  "payload": { ... }         // Dane specyficzne dla typu
}
```

### Typy wiadomości WebSocket

| Typ | Kierunek | Opis |
|-----|----------|------|
| `auth` | C → S | Uwierzytelnienie tokenem JWT |
| `auth_response` | S → C | Odpowiedź uwierzytelnienia |
| `chat_message` | C → S | Wysłanie wiadomości |
| `message_sent` | S → C | Potwierdzenie wysłania |
| `typing_start/stop` | C ↔ S | Wskaźnik pisania |
| `presence_update` | S → C | Zmiana statusu użytkownika |
| `room_join/leave` | C → S | Dołączenie/opuszczenie pokoju |
| `file_upload_*` | C ↔ S | Transfer plików |
| `reaction_add/remove` | C ↔ S | Reakcje na wiadomości |

---

## WebSocket - komunikacja klient-serwer

### Połączenie

```
ws://host:3000/ws?token=JWT_TOKEN
```

### Sekwencja uwierzytelnienia

```
Klient                                 Serwer
   |                                      |
   |  ──── WebSocket Connect ────────────>|
   |                                      |
   |  ──── auth { token: "..." } ────────>|
   |                                      |
   |  <──── auth_response { user: ... } ──|
   |                                      |
   |  ──── room_list {} ─────────────────>|
   |                                      |
   |  <──── room_list { rooms: [...] } ───|
```

### Heartbeat (Tętno)

- Klient wysyła `ping` co 30 sekund
- Serwer odpowiada `pong`
- Brak odpowiedzi przez 60s = rozłączenie

### Obsługa rozłączeń

- Automatyczne ponowne połączenie z exponential backoff
- Maksymalna liczba prób: 10
- Opóźnienia: 1s, 2s, 4s, 8s, 16s, 30s (max)

---

## P2P TCP - sieć mesh

### Architektura sieci mesh

Każdy węzeł backendu może komunikować się bezpośrednio z innymi węzłami:

```
   Węzeł A ◄──────────► Węzeł B
      ▲                    ▲
      │                    │
      └────► Węzeł C ◄─────┘
```

### Protokół NDJSON (Newline-Delimited JSON)

Każda wiadomość P2P to jedna linia JSON zakończona `\n`:

```json
{"id":"uuid","origin_node":"uuid","ttl":3,"msg_type":"chat_relay","payload":{...}}
```

### Pola wiadomości P2P

| Pole | Typ | Opis |
|------|-----|------|
| `id` | UUID | Unikalny ID do deduplikacji |
| `origin_node` | UUID | ID węzła źródłowego |
| `ttl` | u8 | Time-to-live (maks. skoków) |
| `msg_type` | string | Typ wiadomości P2P |
| `payload` | JSON | Dane wiadomości |

### Routing z zalewaniem (Flood Routing)

1. Węzeł otrzymuje wiadomość
2. Sprawdza czy `id` już widziano (cache LRU 10000 wpisów)
3. Jeśli nowa i `ttl > 0`:
   - Dostarczenie lokalne (do podłączonych klientów)
   - Przekazanie do wszystkich sąsiadów z `ttl - 1`

### Deduplikacja

```rust
struct SeenMessages {
    cache: LruCache<Uuid, ()>,  // 10000 wpisów
}

fn is_duplicate(&self, id: Uuid) -> bool {
    self.cache.contains(&id)
}

fn mark_seen(&mut self, id: Uuid) {
    self.cache.put(id, ());
}
```

---

## UDP - komunikacja czasu rzeczywistego

### Zastosowania

1. **Odkrywanie węzłów** - broadcast w LAN
2. **Wskaźniki pisania** - niski priorytet, bez gwarancji dostarczenia
3. **Aktualizacje obecności** - okresowe broadcasty

### Format wiadomości UDP

```json
{
  "msg_type": "announce",
  "node_id": "uuid",
  "payload": { ... }
}
```

### Typy wiadomości UDP

| Typ | Opis |
|-----|------|
| `announce` | Ogłoszenie obecności węzła |
| `query` | Zapytanie o dostępne węzły |
| `response` | Odpowiedź z listą węzłów |
| `presence_broadcast` | Status użytkownika |
| `typing_indicator` | Wskaźnik pisania |

### Port UDP

- Domyślny: `45678`
- Broadcast na `255.255.255.255:45678`

---

## Odkrywanie węzłów

### Metody odkrywania

1. **UDP Broadcast** (główna dla LAN)
   - Broadcast co 5 sekund
   - Timeout węzła: 30 sekund bez odpowiedzi

2. **mDNS (DNS-SD)** (alternatywna)
   - Rejestracja usługi: `_komunikator._tcp.local.`
   - Automatyczne odkrywanie w sieci lokalnej

### Sekwencja odkrywania

```
Węzeł A                               Węzeł B
   |                                     |
   |  ── UDP announce { port, users } ─→ | (broadcast)
   |                                     |
   |  ←─ UDP announce { port, users } ── | (broadcast)
   |                                     |
   |  ── TCP connect ───────────────────>|
   |                                     |
   |  ── node_announce { ... } ─────────>|
   |                                     |
   |  <── Connected ────────────────────|
```

### Payload ogłoszenia

```json
{
  "node_id": "uuid-węzła",
  "tcp_port": 45679,
  "users": ["uuid-user1", "uuid-user2"]
}
```

---

## Transfer plików

### Architektura transferu

```
Klient                     Serwer
   |                          |
   | ─ file_upload_start ───→ | (metadane)
   |                          |
   | ←─ { transfer_id, ... }─ | (potwierdzenie)
   |                          |
   | ─ file_upload_chunk ───→ | (chunk 0)
   | ←─ file_upload_progress─ |
   |                          |
   | ─ file_upload_chunk ───→ | (chunk 1)
   | ←─ file_upload_progress─ |
   |       ...                |
   |                          |
   | ←─ file_upload_complete─ | (sukces + attachment)
```

### Parametry transferu

| Parametr | Wartość |
|----------|---------|
| Rozmiar chunka | 256 KB |
| Maksymalny rozmiar pliku | 100 MB |
| Algorytm sumy kontrolnej | SHA-256 |
| Kodowanie danych | Base64 |

### Wznawianie transferu

1. Klient wysyła `file_upload_start` z `transfer_id` poprzedniego transferu
2. Serwer zwraca `current_chunk` - numer następnego oczekiwanego chunka
3. Klient kontynuuje od tego chunka

### Weryfikacja integralności

```rust
// Po zakończeniu wszystkich chunków
let computed_hash = sha256::finalize(hasher);
if computed_hash != expected_checksum {
    return Err(TransferError::ChecksumMismatch);
}
// Przenieś z .tmp do docelowej ścieżki
```

---

## Szyfrowanie end-to-end

### Protokół Double Ratchet (Signal Protocol)

Implementacja oparta na protokole Signal dla szyfrowania wiadomości:

```
         Alice                              Bob
           |                                  |
     [Identity Key]                    [Identity Key]
     [Signed PreKey]                   [Signed PreKey]
     [One-Time PreKeys]                [One-Time PreKeys]
           |                                  |
           |←─────── Key Bundle ──────────────|
           |                                  |
     X3DH Key Agreement                       |
           |                                  |
           |─────── Initial Message ─────────→|
           |      (z kluczem sesji)           |
           |                                  |
     [Ratcheting]                      [Ratcheting]
           |                                  |
           |←────── Encrypted Msg ────────────|
           |─────── Encrypted Msg ───────────→|
```

### Wymiana kluczy X3DH

```typescript
// Alice oblicza klucz sesji
const sharedSecret = X3DH(
  aliceIdentityKey,
  aliceEphemeralKey,
  bobIdentityKey,
  bobSignedPreKey,
  bobOneTimePreKey  // opcjonalnie
);
```

### Ratcheting (krokowanie)

- **Symetryczne ratcheting**: Nowy klucz dla każdej wiadomości
- **Asymetryczne ratcheting**: Nowa para kluczy DH przy każdej odpowiedzi
- **Forward Secrecy**: Kompromitacja klucza nie ujawnia poprzednich wiadomości

### Szyfrowanie wiadomości

```typescript
interface EncryptedMessage {
  header: {
    publicKey: Uint8Array;  // Klucz DH nadawcy
    prevChainLength: number;
    messageNumber: number;
  };
  ciphertext: Uint8Array;  // AES-256-GCM
  nonce: Uint8Array;       // 12 bajtów
}
```

---

## Rozmowy głosowe i wideo

### WebRTC - architektura

```
   Klient A                  Serwer                  Klient B
      |                         |                        |
      |── call_initiate ───────>|                        |
      |                         |── call_incoming ──────>|
      |                         |                        |
      |                         |<─── call_accept ───────|
      |<── call_accepted ───────|                        |
      |                         |                        |
      |                     ICE Signaling                |
      |── ice_candidate ───────>|── ice_candidate ──────>|
      |<── ice_candidate ───────|<─ ice_candidate ───────|
      |                         |                        |
      |◄═══════════════════ WebRTC P2P ═════════════════►|
      |                   (DTLS-SRTP)                    |
```

### Sygnalizacja przez WebSocket

```json
// Inicjacja połączenia
{
  "type": "call_initiate",
  "payload": {
    "target_user_id": "uuid",
    "call_type": "video",  // "audio" lub "video"
    "sdp_offer": "..."
  }
}

// Akceptacja
{
  "type": "call_accept",
  "payload": {
    "call_id": "uuid",
    "sdp_answer": "..."
  }
}

// Wymiana ICE candidates
{
  "type": "ice_candidate",
  "payload": {
    "call_id": "uuid",
    "candidate": "..."
  }
}
```

### Szyfrowanie połączeń (SRTP)

- **DTLS**: Wymiana kluczy przed rozpoczęciem strumienia
- **SRTP**: Szyfrowanie mediów AES-128-CTR
- **SRTCP**: Szyfrowanie pakietów kontrolnych

### Kodeki

| Typ | Kodek | Parametry |
|-----|-------|-----------|
| Audio | Opus | 48 kHz, stereo, 64-128 kbps |
| Wideo | VP8/VP9 | Adaptive bitrate |

### Obsługa NAT - ICE

1. **STUN**: Odkrywanie publicznego IP/portu
2. **TURN**: Relay gdy P2P niemożliwe
3. **ICE Candidates**: Host → Server Reflexive → Relay

---

## Porty i adresy

| Usługa | Port | Protokół |
|--------|------|----------|
| HTTP/WebSocket | 3000 | TCP |
| P2P Mesh | 45679 | TCP |
| Discovery | 45678 | UDP |
| mDNS | 5353 | UDP |

---

## Diagram sekwencji - pełny przepływ wiadomości

```
Klient A        Backend A        Backend B        Klient B
    |               |                |                |
    |─ WS: chat ───>|                |                |
    |               |─ TCP: relay ──>|                |
    |               |                |─ WS: msg_sent─>|
    |<─ WS: sent ───|                |                |
    |               |                |                |
    |               |                |<─ WS: read ────|
    |               |<─ TCP: read ───|                |
    |<─ WS: read ───|                |                |
```

---

## Autorzy

Dokumentacja przygotowana dla projektu Komunikator v2.
