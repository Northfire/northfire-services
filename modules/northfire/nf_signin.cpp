/* Recent additions and changes built by Kyle Bargman, link@northfire.org, 2026-12-27. */
/*
 * Northfire Services: nf_signin - sign-in tokens for devices, and signing in a
 * new computer by scanning a QR code with a phone that is already signed in.
 *
 * Built by Kyle Bargman, link@northfire.org, 2026-12-27, for the Northfire IRC Network.
 *
 * Device tokens (so "keep me signed in" never keeps the password):
 *   NickServ TOKEN NEW [label]   a token for this device, shown once:
 *                                "nfdev:<id>.<secret>", used as the password
 *                                (SASL PLAIN or IDENTIFY). Only a SHA-256 of the
 *                                secret is kept. A token counts as the second step
 *                                (it was made by a connection that had passed it).
 *   NickServ TOKEN LIST          the account's tokens: id, label, made, last used
 *   NickServ TOKEN DEL <id|ALL>  forget one, or all
 * At most 20 per account (a 21st replaces the one used longest ago); a token
 * unused for 90 days stops working and is forgotten.
 *
 * Replies an app reads are short lines (services wrap lines over 100 bytes):
 *   "nfdev:<id>.<secret>", "TOKEN <id> made <date> used <date> :<label>",
 *   "QRLOGIN <id> WAITING <ip>" (+ "QRLOGIN <id> HOST <host>"),
 *   "QRLOGIN <id> APPROVED <account>", "QRLOGIN <id> DENIED", "QRLOGIN <id> EXPIRED";
 * each followed by a line for people.
 *
 * QR sign-in:
 *   The new computer starts SASL with the mechanism NORTHFIRE-QR. Services
 *   answers with a request id (base64, like any SASL data) and holds the session.
 *   The computer shows it as a QR code. The phone, signed in, sends
 *     NickServ QRLOGIN INFO <id>      where the waiting computer is connecting from
 *     NickServ QRLOGIN APPROVE <id>   sign it in to the phone's account
 *     NickServ QRLOGIN DENY <id>      refuse it
 *   ns_sasl drops a session after 60 seconds, so the computer starts again with a
 *   fresh id about every 45 seconds. An id works once. Approving tells the
 *   account's other connections.
 *
 *   module { name = "nf_signin" }
 *   command { service = "NickServ"; name = "TOKEN"; command = "nickserv/token"; }
 *   command { service = "NickServ"; name = "QRLOGIN"; command = "nickserv/qrlogin"; }
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "module.h"
#include "modules/nickserv/sasl.h"
#include "sha2/sha2.c"

#include <random>

namespace
{
	const Anope::string TOKEN_PREFIX = "nfdev:";
	const size_t MAX_TOKENS = 20;
	const time_t TOKEN_UNUSED = 90 * 86400;
	const size_t LABEL_LEN = 32;
	const time_t QR_TIME = 60;          /* ns_sasl's session lifetime */
	const size_t QR_MAX = 500;          /* waiting computers, network-wide */
	const size_t QR_MAX_PER_IP = 3;

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: random bytes from the system's secure source */
	std::string RandomBytes(size_t n)
	{
		static std::random_device device;
		std::string out;
		while (out.size() < n)
		{
			auto v = device();
			for (size_t i = 0; i < sizeof(v) && out.size() < n; ++i, v >>= 8)
				out.push_back(static_cast<char>(v & 0xFF));
		}
		return out;
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: lower-case hex of n random bytes */
	Anope::string RandomHex(size_t n)
	{
		const auto b = RandomBytes(n);
		return Anope::Hex(b.data(), b.size()).lower();
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: SHA-256 of a token secret, in hex */
	Anope::string HashSecret(const Anope::string &secret)
	{
		sha256_ctx ctx;
		sha256_init(&ctx);
		const auto in = "northfire device token\n" + secret.str();
		sha256_update(&ctx, reinterpret_cast<const unsigned char *>(in.data()), in.size());
		unsigned char digest[SHA256_DIGEST_SIZE];
		sha256_final(&ctx, digest);
		return Anope::Hex(reinterpret_cast<const char *>(digest), sizeof(digest)).lower();
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: a date as 2026-12-27 (UTC), short enough never to wrap */
	Anope::string Day(time_t t)
	{
		char buf[16];
		struct tm tm;
		gmtime_r(&t, &tm);
		strftime(buf, sizeof(buf), "%Y-%m-%d", &tm);
		return buf;
	}

	bool IsHex(const Anope::string &s)
	{
		for (char c : s.str())
		{
			if (!isxdigit(static_cast<unsigned char>(c)))
				return false;
		}
		return !s.empty();
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: one device token as stored */
	struct Token final
	{
		Anope::string id;    /* 8 hex */
		Anope::string hash;  /* HashSecret(secret) */
		time_t created = 0;
		time_t used = 0;
		Anope::string label;
	};

	/* Stored as "id,hash,created,used,labelhex" separated by spaces */
	std::vector<Token> ParseTokens(const Anope::string *stored)
	{
		std::vector<Token> out;
		if (!stored)
			return out;
		spacesepstream sep(*stored);
		for (Anope::string entry; sep.GetToken(entry);)
		{
			commasepstream f(entry, true);
			Token t;
			Anope::string created, used, label;
			if (!f.GetToken(t.id) || !f.GetToken(t.hash) || !f.GetToken(created) || !f.GetToken(used))
				continue;
			f.GetToken(label);
			t.created = Anope::Convert<time_t>(created, 0);
			t.used = Anope::Convert<time_t>(used, 0);
			if (IsHex(label) && label.length() % 2 == 0 && label.length() <= LABEL_LEN * 2)
				Anope::Unhex(label, t.label);
			out.push_back(t);
		}
		return out;
	}

	Anope::string JoinTokens(const std::vector<Token> &tokens)
	{
		Anope::string out;
		for (const auto &t : tokens)
		{
			if (!out.empty())
				out += " ";
			out += t.id + "," + t.hash + "," + Anope::ToString(t.created) + "," + Anope::ToString(t.used) + ","
				+ (t.label.empty() ? "" : Anope::Hex(t.label.str()).lower());
		}
		return out;
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: a label made safe: printable, trimmed, at most 32 bytes, never cut mid-character */
	Anope::string CleanLabel(const Anope::string &in)
	{
		std::string s;
		for (char c : in.str())
		{
			if (static_cast<unsigned char>(c) < 0x20 || c == 0x7F)
				continue;
			s.push_back(c);
		}
		while (!s.empty() && s.back() == ' ')
			s.pop_back();
		while (!s.empty() && s.front() == ' ')
			s.erase(0, 1);
		if (s.size() > LABEL_LEN)
		{
			size_t n = LABEL_LEN;
			while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80)
				--n;
			s.resize(n);
		}
		return s;
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: a computer waiting for a QR approval */
	struct QRWait final
	{
		Anope::string id;      /* 32 hex */
		Anope::string uid;     /* the SASL session's user */
		time_t created = 0;    /* the SASL session's creation time */
		Anope::string ip, host;
	};
	std::vector<QRWait> qr_waits;

	void ExpireQR()
	{
		qr_waits.erase(std::remove_if(qr_waits.begin(), qr_waits.end(), [](const QRWait &w) {
			return w.created + QR_TIME < Anope::CurTime;
		}), qr_waits.end());
	}

	QRWait *FindQR(const Anope::string &id)
	{
		ExpireQR();
		for (auto &w : qr_waits)
		{
			if (Anope::TimingSafeEquals(w.id, id.lower()))
				return &w;
		}
		return nullptr;
	}

	void DropQR(const Anope::string &id)
	{
		qr_waits.erase(std::remove_if(qr_waits.begin(), qr_waits.end(), [&id](const QRWait &w) { return w.id == id; }), qr_waits.end());
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: where a waiting computer is, for the phone to check */
	Anope::string WhereFrom(const QRWait &w)
	{
		if (!w.host.empty() && w.host != w.ip && !w.ip.empty())
			return w.host + " (" + w.ip + ")";
		if (!w.ip.empty())
			return w.ip;
		return w.host.empty() ? "an unknown address" : w.host;
	}
}

/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: the SASL mechanism the new computer uses */
class QRMechanism final
	: public SASL::Mechanism
{
public:
	QRMechanism(Module *o)
		: SASL::Mechanism(o, "NORTHFIRE-QR")
	{
	}

	bool ProcessMessage(SASL::Session *sess, const SASL::Message &m) override
	{
		if (m.type == "S")
		{
			ExpireQR();
			size_t from_ip = 0;
			for (const auto &w : qr_waits)
			{
				if (!sess->ip.empty() && w.ip == sess->ip)
					++from_ip;
			}
			if (qr_waits.size() >= QR_MAX || from_ip >= QR_MAX_PER_IP)
				return false;

			/* One wait per connection: starting again replaces the old one */
			qr_waits.erase(std::remove_if(qr_waits.begin(), qr_waits.end(), [sess](const QRWait &w) { return w.uid == sess->uid; }), qr_waits.end());

			QRWait w;
			w.id = RandomHex(16);
			w.uid = sess->uid;
			w.created = sess->created;
			w.ip = sess->ip;
			w.host = sess->hostname;
			qr_waits.push_back(w);
			SASL::service->SendMessage(sess, "C", Anope::B64Encode(w.id));
			return true;
		}
		/* Anything the computer sends while it waits is ignored; it is approved from the phone */
		return true;
	}
};

/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: NickServ TOKEN */
class CommandNSToken final
	: public Command
{
	SerializableExtensibleItem<Anope::string> &store;

public:
	CommandNSToken(Module *creator, SerializableExtensibleItem<Anope::string> &s)
		: Command(creator, "nickserv/token", 1, 2)
		, store(s)
	{
		this->SetDesc(_("Sign-in tokens for your devices"));
		this->SetSyntax(_("NEW [\037label\037]"));
		this->SetSyntax(_("LIST"));
		this->SetSyntax(_("DEL {\037id\037 | ALL}"));
		this->RequireUser(true);
	}

	void Execute(CommandSource &source, const std::vector<Anope::string> &params) override
	{
		NickCore *nc = source.GetAccount();
		if (!nc)
		{
			source.Reply(NICK_IDENTIFY_REQUIRED);
			return;
		}
		const auto what = params[0].upper();
		auto tokens = ParseTokens(store.Get(nc));
		const auto before = tokens.size();
		tokens.erase(std::remove_if(tokens.begin(), tokens.end(), [](const Token &t) { return t.used + TOKEN_UNUSED < Anope::CurTime; }), tokens.end());

		if (what == "NEW")
		{
			if (tokens.size() >= MAX_TOKENS)
			{
				auto oldest = std::min_element(tokens.begin(), tokens.end(), [](const Token &a, const Token &b) { return a.used < b.used; });
				source.Reply(_("You had %zu tokens, so \002%s\002 (used longest ago) was removed."), MAX_TOKENS, oldest->id.c_str());
				tokens.erase(oldest);
			}
			Token t;
			do
				t.id = RandomHex(4);
			while (std::any_of(tokens.begin(), tokens.end(), [&t](const Token &o) { return o.id == t.id; }));
			const auto secret = RandomHex(24);
			t.hash = HashSecret(secret);
			t.created = t.used = Anope::CurTime;
			t.label = CleanLabel(params.size() > 1 ? params[1] : "");
			tokens.push_back(t);
			store.Set(nc, JoinTokens(tokens));
			Log(LOG_COMMAND, source, this) << "to make sign-in token " << t.id << (t.label.empty() ? "" : " (" + t.label + ")");
			source.Reply(_("New sign-in token \002%s\002, shown once:"), t.id.c_str());
			source.Reply("%s%s.%s", TOKEN_PREFIX.c_str(), t.id.c_str(), secret.c_str());
			source.Reply(_("Use it as the password on this device only. \002%s DEL %s\002 stops it working."), source.command.c_str(), t.id.c_str());
			return;
		}

		if (what == "LIST")
		{
			if (tokens.size() != before)
				store.Set(nc, JoinTokens(tokens));
			if (tokens.empty())
			{
				source.Reply(_("You have no sign-in tokens."));
				return;
			}
			source.Reply(_("Sign-in tokens for \002%s\002:"), nc->display.c_str());
			for (const auto &t : tokens)
				source.Reply("TOKEN %s made %s used %s :%s", t.id.c_str(), Day(t.created).c_str(), Day(t.used).c_str(),
					t.label.empty() ? "(no label)" : t.label.c_str());
			source.Reply(_("End of tokens. A token unused for 90 days stops working."));
			return;
		}

		if (what == "DEL" && params.size() > 1)
		{
			const auto id = params[1].lower();
			if (id == "all")
			{
				store.Unset(nc);
				Log(LOG_COMMAND, source, this) << "to remove all sign-in tokens";
				source.Reply(_("All your sign-in tokens were removed."));
				return;
			}
			auto it = std::find_if(tokens.begin(), tokens.end(), [&id](const Token &t) { return t.id == id; });
			if (it == tokens.end())
			{
				source.Reply(_("You have no sign-in token \002%s\002."), id.c_str());
				return;
			}
			tokens.erase(it);
			if (tokens.empty())
				store.Unset(nc);
			else
				store.Set(nc, JoinTokens(tokens));
			Log(LOG_COMMAND, source, this) << "to remove sign-in token " << id;
			source.Reply(_("Sign-in token \002%s\002 was removed."), id.c_str());
			return;
		}

		this->OnSyntaxError(source, what);
	}

	bool OnHelp(CommandSource &source, const Anope::string &subcommand) override
	{
		this->SendSyntax(source);
		source.Reply(" ");
		source.Reply(_(
			"A sign-in token lets an app keep you signed in without keeping your "
			"password. \002NEW\002 makes one (shown once) for the device you are on; "
			"the app uses it as the password. \002LIST\002 shows your tokens and "
			"\002DEL\002 stops one working, or all of them. A token unused for 90 "
			"days stops working by itself."
		));
		return true;
	}
};

/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: NickServ QRLOGIN */
class CommandNSQRLogin final
	: public Command
{
public:
	CommandNSQRLogin(Module *creator)
		: Command(creator, "nickserv/qrlogin", 2, 2)
	{
		this->SetDesc(_("Sign in a computer by its QR code"));
		this->SetSyntax(_("{INFO | APPROVE | DENY} \037code\037"));
		this->RequireUser(true);
	}

	void Execute(CommandSource &source, const std::vector<Anope::string> &params) override
	{
		NickCore *nc = source.GetAccount();
		if (!nc)
		{
			source.Reply(NICK_IDENTIFY_REQUIRED);
			return;
		}
		const auto what = params[0].upper();
		const auto id = params[1].lower();
		auto *w = FindQR(id);
		SASL::Session *sess = w && SASL::service ? SASL::service->GetSession(w->uid) : nullptr;
		if (!w || !sess || sess->created != w->created || !sess->mech || sess->mech->name != "NORTHFIRE-QR")
		{
			if (w)
				DropQR(w->id);
			source.Reply("QRLOGIN %s EXPIRED", IsHex(id) && id.length() == 32 ? id.c_str() : "-");
			source.Reply(_("That code has expired or was already used. Scan the new one."));
			return;
		}

		if (what == "INFO")
		{
			source.Reply("QRLOGIN %s WAITING %s", id.c_str(), w->ip.empty() ? "-" : w->ip.c_str());
			if (!w->host.empty() && w->host != w->ip && w->host.length() <= 50)
				source.Reply("QRLOGIN %s HOST %s", id.c_str(), w->host.c_str());
			source.Reply(_("A computer at %s is waiting to sign in. Approve it only if you are at that computer now."), WhereFrom(*w).c_str());
			return;
		}

		if (what == "DENY")
		{
			const auto where = WhereFrom(*w);
			DropQR(w->id);
			SASL::service->Fail(sess);
			delete sess;
			source.Reply("QRLOGIN %s DENIED", id.c_str());
			source.Reply(_("Refused the computer at %s."), where.c_str());
			return;
		}

		if (what == "APPROVE")
		{
			const auto where = WhereFrom(*w);
			DropQR(w->id);
			if (nc->HasExt("NS_SUSPENDED"))
			{
				source.Reply(NICK_X_SUSPENDED, nc->display.c_str());
				return;
			}
			Log(LOG_COMMAND, source, this) << "to sign in a computer at " << where << " by QR code";
			SASL::service->Succeed(sess, nc);
			delete sess;
			source.Reply("QRLOGIN %s APPROVED %s", id.c_str(), nc->display.c_str());
			source.Reply(_("The computer at %s is signed in to \002%s\002."), where.c_str(), nc->display.c_str());
			auto *ns = Config->GetClient("NickServ");
			for (auto *other : nc->users)
			{
				if (other != source.GetUser())
					other->SendMessage(ns, _("A computer at %s was signed in to \002%s\002 by QR code from %s. If that wasn't you, use \002/msg NickServ SIGNOUT ALL\002 and change your password."),
						where.c_str(), nc->display.c_str(), source.GetNick().c_str());
			}
			return;
		}

		this->OnSyntaxError(source, what);
	}

	bool OnHelp(CommandSource &source, const Anope::string &subcommand) override
	{
		this->SendSyntax(source);
		source.Reply(" ");
		source.Reply(_(
			"Signs in a computer that shows a Northfire QR code, without typing your "
			"password there. Scan the code with the app on your phone: it uses "
			"\002INFO\002 to show where the computer is connecting from, then "
			"\002APPROVE\002 (or \002DENY\002). Only approve a computer you are "
			"sitting at now: never a code someone sent you, because approving it "
			"gives them your account."
		));
		return true;
	}
};

class NFSignIn final
	: public Module
{
	SerializableExtensibleItem<Anope::string> tokens;
	QRMechanism qrmech;
	CommandNSToken commandnstoken;
	CommandNSQRLogin commandnsqrlogin;

public:
	NFSignIn(const Anope::string &modname, const Anope::string &creator)
		: Module(modname, creator, THIRD)
		, tokens(this, "nf_device_tokens")
		, qrmech(this)
		, commandnstoken(this, tokens)
		, commandnsqrlogin(this)
	{
		this->SetAuthor("Kyle Bargman");
		this->SetVersion("1.0");
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: "nfdev:<id>.<secret>" as the password */
	void OnCheckAuthentication(User *u, IdentifyRequest *req) override
	{
		const auto &pw = req->GetPassword();
		if (pw.length() <= TOKEN_PREFIX.length() || pw.compare(0, TOKEN_PREFIX.length(), TOKEN_PREFIX) != 0)
			return;
		const auto rest = pw.substr(TOKEN_PREFIX.length());
		const auto dot = rest.find('.');
		if (dot == Anope::string::npos)
			return;
		const auto id = rest.substr(0, dot).lower();
		const auto secret = rest.substr(dot + 1).lower();

		auto *na = NickAlias::Find(req->GetAccount());
		if (!na)
			return;
		auto list = ParseTokens(tokens.Get(na->nc));
		for (auto &t : list)
		{
			if (t.id != id || !Anope::TimingSafeEquals(t.hash, HashSecret(secret)))
				continue;
			if (t.used + TOKEN_UNUSED < Anope::CurTime)
				return;
			t.used = Anope::CurTime;
			tokens.Set(na->nc, JoinTokens(list));
			Log(LOG_NORMAL, "signin") << "Sign-in token " << id << " used for " << na->nc->display << " from " << req->GetAddress();
			req->SetSecondFactorDone();
			req->Success(this, na);
			return;
		}
	}
};

MODULE_INIT(NFSignIn)
