// Build the only permitted call locally. Never sign calldata from an inbox entry.
export const MAILBOX = "0x02df32b811760f84f7d85acd359bb2eb0a570fd7";
const INBOX = "0x51a7f6a82d8059682354c3625e8a1c02beff14587acfc4a9ed4538d0d687d22e";
const hash = /^0x[\da-f]{64}$/i;
const lower = (s) => String(s).toLowerCase();
const word = (s) => s.padStart(64, "0");

export function slotKey(m) {
  const slot = m?.base_slot;
  if (m?.dir !== "in" || typeof m.txid !== "string" || !hash.test(m.txid) || typeof slot?.recipient !== "string" ||
      !/^0x[\da-f]{40}$/i.test(slot.recipient) || typeof slot.sequence !== "string" ||
      !/^(0|[1-9]\d{0,19})$/.test(slot.sequence) || BigInt(slot.sequence) >= 1n << 64n) return "";
  return "baseBurn:" + lower(slot.recipient) + ":" + slot.sequence;
}

export async function burnSlot(m, wallet, rpc, save, prior, allowSend) {
  if (!slotKey(m)) throw Error("Invalid Base slot");
  const from = lower(m.base_slot.recipient);
  const addr = word(from.slice(2));
  const seq = word(BigInt(m.base_slot.sequence).toString(16));
  const args = addr + seq;
  async function checkWallet() {
    if (lower(wallet?.address) !== from || lower((await rpc("eth_accounts", []))?.[0]) !== from)
      throw Error("Connect the recipient wallet");
    if (Number(await rpc("eth_chainId", [])) !== 8453) throw Error("Switch wallet to Base");
  }
  await checkWallet();
  const delivery = await rpc("eth_getTransactionReceipt", [m.txid]);
  if (Number(delivery?.status) !== 1 || lower(delivery.transactionHash) !== lower(m.txid) ||
      !delivery.logs?.some(l => !l.removed && lower(l.address) === MAILBOX &&
        lower(l.topics?.[0]) === INBOX && lower(l.topics?.[1]) === "0x" + addr &&
        lower(l.topics?.[3]) === "0x" + seq)) throw Error("No matching Base delivery");
  async function empty() {
    const raw = await rpc("eth_call", [{ from, to: MAILBOX, data: "0x014c2add" + args }, "latest"]);
    if (!/^0x(?:[a-f0-9]{64}){4,}$/i.test(raw) || raw.slice(130,194) !== word("60") ||
        BigInt("0x" + raw.slice(66,130)) !== BigInt(delivery.blockNumber)) throw Error("Invalid slot read");
    const size = BigInt("0x" + raw.slice(194,258));
    if ((size + 31n) / 32n !== BigInt((raw.length - 258) / 64)) throw Error("Incomplete slot read");
    return size === 0n;
  }
  let txid = prior?.txid;
  if (!txid) {
    if (await empty()) return save({ status: "Slot empty" });
    if (prior?.locked || !allowSend) return save({ status: "Check wallet activity", locked: true });
    await checkWallet();
    await save({ status: "Awaiting wallet", locked: true });
    txid = await rpc("eth_sendTransaction", [{
      from, to: MAILBOX, chainId: "0x2105", value: "0x0", data: "0x9dc29fac" + args,
    }]);
    if (typeof txid !== "string" || !hash.test(txid)) throw Error("Check wallet activity");
    await save({ status: "Burn submitted", txid, locked: true });
  }
  const receipt = await rpc("eth_getTransactionReceipt", [txid]);
  if (!receipt) return;
  if (lower(receipt.transactionHash) !== lower(txid) || lower(receipt.from) !== from ||
      lower(receipt.to) !== MAILBOX || Number(receipt.status) !== 1)
    throw Error("Burn receipt failed");
  const tx = await rpc("eth_getTransactionByHash", [txid]);
  if (lower(tx?.hash) !== lower(txid) || lower(tx.input) !== "0x9dc29fac" + args ||
      BigInt(tx.value) !== 0n) throw Error("Burn transaction mismatch");
  await checkWallet();
  if (!await empty()) throw Error("Slot still populated");
  await save({ status: "Burn verified", txid, locked: true, verified: true });
}
