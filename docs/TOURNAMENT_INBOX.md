# Private SapTournament refund reminders

A player can watch their local SapTable for a refundable registration and carry a reminder to a second device through an existing Spore E2 conversation. The receiving device checks its own SapTable before recording the reminder. Both devices need access to the same player's active wallet in SapTable.

Create a private policy file on each device. Set `source` to the configured local table. Copy the network, genesis hash, contract ID and primary wallet address from your own configuration.

```json
{
  "source": "http://127.0.0.1:8090/api/table/weekly/tournament-inbox",
  "network": "testnet",
  "genesis": "<64 lowercase hex characters>",
  "scid": "<64 lowercase hex characters>",
  "wallet": "<your primary deto address>"
}
```

Run one read, or add `-interval 30s` to keep watching. Each newly eligible registration produces one private file under `private/watch/`. The event ID covers the network, genesis, contract, round, registration, amount, opening and maturity heights, and wallet. Different processes and restarts deduplicate the same event.

```sh
spore tournament watch -policy watch.json -dir private
```

Use the usual E2 configuration and an established session for the two devices. The sender chooses the file and recipient. The receiver saves attachments to a private local directory.

```sh
spore msg reply-e2 -config sender.json -to RECIPIENT -session SESSION_ID -msg-file private/watch/EVENT_ID.json
spore msg recv-e2 -config recipient.json -out-dir received
spore tournament inbox -policy watch.json -dir private -file received/RECEIVED_FILENAME.msg
```

The last command queries the recipient's pinned source every time, including for a previously reviewed event. If the chain, account or contract differs, the API is unavailable, or the registration is no longer eligible, the command exits with an error. The received file remains available for retry. A successful review leaves one file under `private/inbox/`. Those files record past observations. Opening a file later does not refresh it.

The card is unsigned application data. Spore carries it in the encrypted E2 body. Keep the policy, exported cards, received attachments and reviewed files in user-private storage, since they contain wallet and registration details. Use SapTable for any separately authorized refund.

Run `go test ./cmd/spore -run TestTournament -count=1` to exercise a loopback API, durable E2 session, attachment receive, outage, stale card and duplicate delivery without a public chain.
