/*
 * Northfire Services: nf_forum - the forums and IRC, together.
 *
 * Built by Kyle Bargman, 2026-11-22, for the Northfire IRC Network.
 *
 * One-click chat: a trusted caller (the relay, nf-anope-rpcd) asks for a one-time
 * login code (RPC northfire.loginToken <account> [2fa]). The browser hands it to
 * the web chat, which signs in with it as the password (SASL PLAIN or IDENTIFY),
 * prefixed "nftoken:". A code works once, for one account, for 60 seconds. Codes
 * live in memory only.
 *
 * Who asks (2026-12-28): the northfire.dev forum, only for a session that signed
 * in with a passkey, and the Zelda Community forum, only in the same relay call
 * that checked the member's password (and two-step code). Those pass "2fa": the
 * caller checked a second step, so the code counts as the second step too. A code
 * minted without "2fa" signs in only accounts without two-step sign-in; an account
 * with it must still send NickServ CODE (nf_twostep). Built by Kyle Bargman,
 * link@northfire.org.
 *
 * And for the forum, through the relay (nf-anope-rpcd):
 *   northfire.account  <account>          the primary nick (display), suspended or not
 *   northfire.announce <#channel> <text>  a line in a channel (only those in "announce")
 *   northfire.notify   <account> <text>   a notice to each of the account's connections,
 *                                         or a memo if none is online
 *   northfire.online   <#channel>         the nicks in a public channel
 *   northfire.sendCode <account> <irc|email>  a sign-in code for the forum (below)
 *   northfire.checkCode <account> <code>      the account, if the code is right
 * NickServ FORUM [nick] gives the link to a member's forum page.
 *
 * Forum sign-in codes (2026-12-25, owner: "no passwords" on the forums): the forum
 * asks for a 6-digit code for an account, sent either as a NickServ notice to the
 * account's connections (only when it is signed in on IRC) or to its email. The code
 * works once, for 10 minutes; three wrong tries void it. One code per account at a
 * time, one send a minute, five an hour and ten a day, so nobody can flood someone's
 * IRC or inbox. Ten wrong codes in a day lock the account's forum codes (sending
 * and checking) until a day after the first of them (2026-12-28), so codes can't be
 * guessed slowly over many days.
 *
 *   module { name = "nf_forum"; forum_url = "https://northfire.dev/forums"; announce = "#Northfire"; }
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "module.h"
#include "modules/rpc.h"
#include "modules/memoserv/service.h"
#include "mail.h"

namespace
{
	const Anope::string TOKEN_PREFIX = "nftoken:";
	const time_t TOKEN_TIME = 60;

	enum
	{
		ERR_NO_ACCOUNT = RPC::ERR_CUSTOM_START,
		ERR_SUSPENDED = RPC::ERR_CUSTOM_START + 1,
		ERR_NOT_ALLOWED = RPC::ERR_CUSTOM_START + 2,
		ERR_NO_CHANNEL = RPC::ERR_CUSTOM_START + 3,
		ERR_NOT_ONLINE = RPC::ERR_CUSTOM_START + 4,
		ERR_NO_EMAIL = RPC::ERR_CUSTOM_START + 5,
		ERR_TOO_SOON = RPC::ERR_CUSTOM_START + 6,
		ERR_BAD_CODE = RPC::ERR_CUSTOM_START + 7,
		ERR_NO_CODE = RPC::ERR_CUSTOM_START + 8,
		ERR_NOT_SENT = RPC::ERR_CUSTOM_START + 9,
		ERR_UNCONFIRMED = RPC::ERR_CUSTOM_START + 10,  /* Built by Kyle Bargman: email not confirmed yet */
		ERR_LOCKED = RPC::ERR_CUSTOM_START + 11,       /* Built by Kyle Bargman, link@northfire.org, 2026-12-28: daily caps */
	};

	/* Built by Kyle Bargman, 2026-12-25: one outstanding forum sign-in code */
	const time_t SIGNIN_TIME = 600;
	const unsigned SIGNIN_TRIES = 3;
	const size_t SIGNIN_HOUR = 5;          /* sends an hour */
	const size_t SIGNIN_DAY = 10;          /* sends a day (Kyle Bargman, link@northfire.org, 2026-12-28) */
	const size_t SIGNIN_FAILS_DAY = 10;    /* wrong codes a day before the account's codes are locked */
	struct SignInCode final
	{
		Anope::string account;  /* lower case */
		Anope::string code;     /* 6 digits */
		time_t expires;
		unsigned tries;
	};
	std::vector<SignInCode> signin_codes;
	std::map<Anope::string, std::vector<time_t>> signin_sends;  /* account (lower case) -> when codes were sent (last day) */
	std::map<Anope::string, std::vector<time_t>> signin_fails;  /* account (lower case) -> when wrong codes came (last day) */
	Mail::Template forumcode("forum_code");
	bool forumcode_ok = false;

	void ExpireSignIn()
	{
		signin_codes.erase(std::remove_if(signin_codes.begin(), signin_codes.end(), [](const SignInCode &c) { return c.expires <= Anope::CurTime; }), signin_codes.end());
		for (auto *m : { &signin_sends, &signin_fails })
		{
			for (auto it = m->begin(); it != m->end();)
			{
				auto &v = it->second;
				v.erase(std::remove_if(v.begin(), v.end(), [](time_t t) { return t + 86400 <= Anope::CurTime; }), v.end());
				it = v.empty() ? m->erase(it) : std::next(it);
			}
		}
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-28: too many wrong forum codes for this account today? */
	bool SignInLocked(const Anope::string &lower)
	{
		auto it = signin_fails.find(lower);
		return it != signin_fails.end() && it->second.size() >= SIGNIN_FAILS_DAY;
	}

	void ForgetSignIn(const Anope::string &lower)
	{
		signin_codes.erase(std::remove_if(signin_codes.begin(), signin_codes.end(), [&](const SignInCode &c) { return c.account == lower; }), signin_codes.end());
	}

	/* Built by Kyle Bargman: one outstanding login code */
	struct Token final
	{
		Anope::string account;  /* lower case */
		Anope::string code;
		time_t expires;
		bool second_factor;  /* Built by Kyle Bargman, link@northfire.org, 2026-12-28: the caller checked a second step */
	};

	std::vector<Token> tokens;
	Anope::string forum_url = "https://northfire.dev/forums";
	std::vector<Anope::string> announce_channels;

	void Expire()
	{
		tokens.erase(std::remove_if(tokens.begin(), tokens.end(), [](const Token &t) { return t.expires <= Anope::CurTime; }), tokens.end());
	}

	/* Built by Kyle Bargman: the forum's page for an account (by its primary nick) */
	Anope::string ProfileURL(const NickCore *nc)
	{
		Anope::string enc;
		for (char c : nc->display)
		{
			if (isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_')
				enc.push_back(c);
			else
				enc += Anope::Format("%%%02X", static_cast<unsigned char>(c));
		}
		return forum_url + "/u/" + enc;
	}

	/* Built by Kyle Bargman: make text safe for one IRC line */
	Anope::string OneLine(const Anope::string &in, size_t max = 400)
	{
		Anope::string out;
		for (char c : in)
		{
			if (c == '\r' || c == '\n' || c == '\0')
				out.push_back(' ');
			else
				out.push_back(c);
			if (out.length() >= max)
				break;
		}
		return out;
	}

	NickCore *FindAccount(const Anope::string &name)
	{
		auto *na = NickAlias::Find(name);
		return na ? na->nc : nullptr;
	}
}

/* Built by Kyle Bargman: RPC northfire.loginToken <account> [2fa]
 * "2fa" (2026-12-28): the caller checked a second step (a passkey, or the account's two-step code) */
class LoginTokenRPC final
	: public RPC::Event
{
public:
	LoginTokenRPC(Module *o) : RPC::Event(o, "northfire.loginToken", 1) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		auto *nc = FindAccount(request.data[0]);
		if (!nc)
		{
			request.Error(ERR_NO_ACCOUNT, "No such account");
			return true;
		}
		if (nc->HasExt("NS_SUSPENDED"))
		{
			request.Error(ERR_SUSPENDED, "Account suspended");
			return true;
		}

		Expire();
		/* at most a few outstanding codes per account */
		const auto lower = nc->display.lower();
		size_t mine = std::count_if(tokens.begin(), tokens.end(), [&](const Token &t) { return t.account == lower; });
		if (mine >= 5)
			tokens.erase(std::find_if(tokens.begin(), tokens.end(), [&](const Token &t) { return t.account == lower; }));

		Token t;
		t.account = lower;
		t.code = Anope::Random(43);  /* about 256 bits */
		t.expires = Anope::CurTime + TOKEN_TIME;
		t.second_factor = request.data.size() > 1 && request.data[1].equals_ci("2fa");
		tokens.push_back(t);

		Log(LOG_NORMAL, "forum") << "Forum asked for a one-time login code for " << nc->display << (t.second_factor ? " (second step checked)" : "");
		request.Root()
			.Reply("account", nc->display)
			.Reply("token", TOKEN_PREFIX + t.code)
			.Reply("expires", static_cast<int64_t>(t.expires));
		return true;
	}
};

/* Built by Kyle Bargman: RPC northfire.account <account> */
class AccountRPC final
	: public RPC::Event
{
public:
	AccountRPC(Module *o) : RPC::Event(o, "northfire.account", 1) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		auto *nc = FindAccount(request.data[0]);
		if (!nc)
		{
			request.Error(ERR_NO_ACCOUNT, "No such account");
			return true;
		}
		request.Root()
			.Reply("account", nc->display)
			.Reply("suspended", nc->HasExt("NS_SUSPENDED"))
			.Reply("online", !nc->users.empty());
		return true;
	}
};

/* Built by Kyle Bargman: RPC northfire.announce <#channel> <text> */
class AnnounceRPC final
	: public RPC::Event
{
public:
	AnnounceRPC(Module *o) : RPC::Event(o, "northfire.announce", 2) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		const auto &chan = request.data[0];
		bool allowed = std::any_of(announce_channels.begin(), announce_channels.end(), [&](const Anope::string &c) { return c.equals_ci(chan); });
		if (!allowed)
		{
			request.Error(ERR_NOT_ALLOWED, "Not a channel the forum may announce in");
			return true;
		}
		auto *c = Channel::Find(chan);
		auto *bi = Config->GetClient("ChanServ");
		if (!c || !bi)
		{
			request.Error(ERR_NO_CHANNEL, "The channel is empty");
			return true;
		}
		IRCD->SendPrivmsg(bi, c->name, OneLine(request.data[1]));
		request.Root().Reply("sent", true);
		return true;
	}
};

/* Built by Kyle Bargman: RPC northfire.notify <account> <text> */
class NotifyRPC final
	: public RPC::Event
{
public:
	NotifyRPC(Module *o) : RPC::Event(o, "northfire.notify", 2) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		auto *nc = FindAccount(request.data[0]);
		if (!nc)
		{
			request.Error(ERR_NO_ACCOUNT, "No such account");
			return true;
		}
		const auto text = OneLine(request.data[1]);
		auto *ns = Config->GetClient("NickServ");
		if (!nc->users.empty() && ns)
		{
			for (auto *u : nc->users)
				u->SendMessage(ns, "[Forums] %s", text.c_str());
			request.Root().Reply("sent", "notice");
			return true;
		}
		if (MemoServ::service)
		{
			MemoServ::service->Send("Forums", nc->display, "[Forums] " + text, false);
			request.Root().Reply("sent", "memo");
			return true;
		}
		request.Root().Reply("sent", "none");
		return true;
	}
};

/* Built by Kyle Bargman: RPC northfire.online <#channel> */
class OnlineRPC final
	: public RPC::Event
{
public:
	OnlineRPC(Module *o) : RPC::Event(o, "northfire.online", 1) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		auto *c = Channel::Find(request.data[0]);
		if (!c || c->HasMode("SECRET") || c->HasMode("PRIVATE"))
		{
			request.Error(ERR_NO_CHANNEL, "No such public channel");
			return true;
		}
		auto &root = request.Root();
		root.Reply("channel", c->name);
		auto &nicks = root.ReplyArray("nicks");
		for (const auto &[u, _] : c->users)
		{
			if (u->server && u->server->IsULined())
				continue;  /* not the services bots */
			nicks.Reply(u->nick);
		}
		return true;
	}
};

/* Built by Kyle Bargman, 2026-12-25: RPC northfire.sendCode <account> <irc|email> */
class SendCodeRPC final
	: public RPC::Event
{
public:
	SendCodeRPC(Module *o) : RPC::Event(o, "northfire.sendCode", 2) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		auto *nc = FindAccount(request.data[0]);
		const auto &via = request.data[1];
		if (!nc)
		{
			request.Error(ERR_NO_ACCOUNT, "No such account");
			return true;
		}
		if (nc->HasExt("NS_SUSPENDED"))
		{
			request.Error(ERR_SUSPENDED, "Account suspended");
			return true;
		}
		if (nc->HasExt("UNCONFIRMED"))
		{
			request.Error(ERR_UNCONFIRMED, "Account not confirmed yet");
			return true;
		}
		auto *ns = Config->GetClient("NickServ");
		const bool irc = via.equals_ci("irc");
		if (!irc && !via.equals_ci("email"))
		{
			request.Error(RPC::ERR_INVALID_PARAMS, "Send the code by irc or email");
			return true;
		}
		if (irc && (nc->users.empty() || !ns))
		{
			request.Error(ERR_NOT_ONLINE, "Not signed in on IRC");
			return true;
		}
		if (!irc && (nc->email.empty() || !Config->GetBlock("mail").Get<bool>("usemail")))
		{
			request.Error(ERR_NO_EMAIL, "No email to send to");
			return true;
		}

		ExpireSignIn();
		const auto lower = nc->display.lower();
		if (SignInLocked(lower))
		{
			request.Error(ERR_LOCKED, "Too many wrong codes today");
			return true;
		}
		auto &sends = signin_sends[lower];
		const auto hour = std::count_if(sends.begin(), sends.end(), [](time_t t) { return t + 3600 > Anope::CurTime; });
		if ((!sends.empty() && sends.back() + 60 > Anope::CurTime) || static_cast<size_t>(hour) >= SIGNIN_HOUR)
		{
			request.Error(ERR_TOO_SOON, "Too many codes asked for");
			return true;
		}
		if (sends.size() >= SIGNIN_DAY)
		{
			request.Error(ERR_LOCKED, "Too many codes asked for today");
			return true;
		}

		ForgetSignIn(lower);  /* one code at a time */
		SignInCode c;
		c.account = lower;
		c.code = Anope::Format("%06u", static_cast<unsigned>(Anope::RandomNumber()) % 1000000U);
		c.expires = Anope::CurTime + SIGNIN_TIME;
		c.tries = 0;

		bool sent = false;
		if (irc)
		{
			for (auto *u : nc->users)
				u->SendMessage(ns, "Your Northfire forum sign-in code is \002%s\002. It works once, for 10 minutes. Didn't ask for it? Ignore this: nobody gets in without the code.", c.code.c_str());
			sent = true;
		}
		else
		{
			Anope::map<Anope::string> vars = {
				{ "nick",   nc->display },
				{ "code",   c.code },
				{ "expiry", Anope::Duration(SIGNIN_TIME, nc) },
			};
			if (forumcode_ok)
				sent = forumcode.Send(nc, vars);
			else
				sent = Mail::Send(nc, "Your Northfire forum sign-in code",
					"Hello,\n\nYour Northfire forum sign-in code is " + c.code + ". It works once, for 10 minutes.\n\n"
					"If you didn't ask for it, ignore this email: nobody gets in without the code.\n\nThe Northfire IRC Network\nhttps://northfire.dev\n");
		}
		if (!sent)
		{
			request.Error(ERR_NOT_SENT, "The code could not be sent");
			return true;
		}

		signin_codes.push_back(c);
		sends.push_back(Anope::CurTime);
		Log(LOG_NORMAL, "forum") << "Forum sign-in code for " << nc->display << " sent by " << (irc ? "IRC" : "email");
		request.Root()
			.Reply("account", nc->display)
			.Reply("sent", irc ? "irc" : "email")
			.Reply("expires", static_cast<int64_t>(c.expires));
		return true;
	}
};

/* Built by Kyle Bargman, 2026-12-25: RPC northfire.checkCode <account> <code> */
class CheckCodeRPC final
	: public RPC::Event
{
public:
	CheckCodeRPC(Module *o) : RPC::Event(o, "northfire.checkCode", 2) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		auto *nc = FindAccount(request.data[0]);
		if (!nc)
		{
			request.Error(ERR_NO_ACCOUNT, "No such account");
			return true;
		}
		ExpireSignIn();
		const auto lower = nc->display.lower();
		if (SignInLocked(lower))
		{
			ForgetSignIn(lower);
			request.Error(ERR_LOCKED, "Too many wrong codes today");
			return true;
		}
		auto it = std::find_if(signin_codes.begin(), signin_codes.end(), [&](const SignInCode &c) { return c.account == lower; });
		if (it == signin_codes.end())
		{
			request.Error(ERR_NO_CODE, "No code waiting (or it expired)");
			return true;
		}
		if (!Anope::TimingSafeEquals(it->code, request.data[1]))
		{
			signin_fails[lower].push_back(Anope::CurTime);
			if (SignInLocked(lower))
			{
				signin_codes.erase(it);
				Log(LOG_NORMAL, "forum") << "Forum sign-in codes locked for a day for " << nc->display << ": too many wrong codes";
				request.Error(ERR_LOCKED, "Too many wrong codes today");
			}
			else if (++it->tries >= SIGNIN_TRIES)
			{
				signin_codes.erase(it);
				request.Error(ERR_NO_CODE, "Too many wrong codes: ask for a new one");
			}
			else
				request.Error(ERR_BAD_CODE, "Wrong code");
			return true;
		}
		signin_codes.erase(it);  /* once */
		if (nc->HasExt("NS_SUSPENDED"))
		{
			request.Error(ERR_SUSPENDED, "Account suspended");
			return true;
		}
		if (nc->HasExt("UNCONFIRMED"))
		{
			request.Error(ERR_UNCONFIRMED, "Account not confirmed yet");
			return true;
		}
		Log(LOG_NORMAL, "forum") << "Forum sign-in code used for " << nc->display;
		if (auto *ns = Config->GetClient("NickServ"))
			for (auto *u : nc->users)
				u->SendMessage(ns, "You signed in to the Northfire forums. Wasn't you? Tell the staff in #Northfire.");
		request.Root().Reply("account", nc->display);
		return true;
	}
};

/* Built by Kyle Bargman: NickServ FORUM [nick] */
class CommandNSForum final
	: public Command
{
public:
	CommandNSForum(Module *creator) : Command(creator, "nickserv/forum", 0, 1)
	{
		this->SetDesc(_("Show the link to a forum page"));
		this->SetSyntax(_("[\037nick\037]"));
	}

	void Execute(CommandSource &source, const std::vector<Anope::string> &params) override
	{
		NickCore *nc = params.empty() ? source.GetAccount() : FindAccount(params[0]);
		if (!nc)
		{
			if (params.empty())
				source.Reply(_("The forums are at %s . Sign in there with your nick and a code sent to you here on IRC or by email."), forum_url.c_str());
			else
				source.Reply(_("\002%s\002 isn't a registered nick."), params[0].c_str());
			return;
		}
		source.Reply(_("Forum page for \002%s\002: %s"), nc->display.c_str(), ProfileURL(nc).c_str());
	}

	bool OnHelp(CommandSource &source, const Anope::string &subcommand) override
	{
		this->SendSyntax(source);
		source.Reply(" ");
		source.Reply(_("Gives the link to a member's page on the Northfire forums "
			"(yours, or another nick's). On the forums you sign in with your nick "
			"and a code that NickServ sends you here on IRC or by email (or a passkey), "
			"and you can chat from there in one click."));
		return true;
	}
};

class NFForum final
	: public Module
{
	LoginTokenRPC tokenrpc;
	AccountRPC accountrpc;
	AnnounceRPC announcerpc;
	NotifyRPC notifyrpc;
	OnlineRPC onlinerpc;
	SendCodeRPC sendcoderpc;
	CheckCodeRPC checkcoderpc;
	CommandNSForum commandnsforum;

public:
	NFForum(const Anope::string &modname, const Anope::string &creator)
		: Module(modname, creator, THIRD)
		, tokenrpc(this)
		, accountrpc(this)
		, announcerpc(this)
		, notifyrpc(this)
		, onlinerpc(this)
		, sendcoderpc(this)
		, checkcoderpc(this)
		, commandnsforum(this)
	{
		this->SetAuthor("Kyle Bargman");
		this->SetVersion("1.2");
	}

	~NFForum() override
	{
		for (auto &t : tokens)
			t.code.clear();
		tokens.clear();
		for (auto &c : signin_codes)
			c.code.clear();
		signin_codes.clear();
		signin_sends.clear();
		signin_fails.clear();
	}

	void OnReload(Configuration::Conf &conf) override
	{
		const auto &block = conf.GetModule(this);
		forum_url = block.Get<const Anope::string>("forum_url", "https://northfire.dev/forums");
		if (forum_url.length() > 1 && forum_url[forum_url.length() - 1] == '/')
			forum_url.erase(forum_url.length() - 1);
		announce_channels.clear();
		spacesepstream sep(block.Get<const Anope::string>("announce", ""));
		for (Anope::string c; sep.GetToken(c);)
			announce_channels.push_back(c);

		/* the email for a forum sign-in code (mail:forum_code); a plain one if it isn't configured */
		try
		{
			forumcode.Reload(conf);
			forumcode_ok = conf.GetBlock("mail").Get<bool>("usemail");
		}
		catch (const ConfigException &ex)
		{
			forumcode_ok = false;
			Log(this) << "No mail:forum_code template, sending plain emails: " << ex.GetReason();
		}
	}

	/* Built by Kyle Bargman: a one-time login code works as the password, once */
	void OnCheckAuthentication(User *u, IdentifyRequest *req) override
	{
		const auto &pw = req->GetPassword();
		if (pw.length() <= TOKEN_PREFIX.length() || pw.compare(0, TOKEN_PREFIX.length(), TOKEN_PREFIX) != 0)
			return;

		auto *na = NickAlias::Find(req->GetAccount());
		if (!na)
			return;

		Expire();
		const auto lower = na->nc->display.lower();
		const auto code = pw.substr(TOKEN_PREFIX.length());
		for (auto it = tokens.begin(); it != tokens.end(); ++it)
		{
			if (it->account != lower || !Anope::TimingSafeEquals(it->code, code))
				continue;
			/* Built by Kyle Bargman, link@northfire.org, 2026-12-28: it counts as the second step only when the
			 * caller checked one; otherwise an account with two-step sign-in still sends NickServ CODE */
			const bool second = it->second_factor || !na->nc->HasExt("nf_twostep_secret");
			tokens.erase(it);  /* once */
			Log(LOG_NORMAL, "forum") << "One-time login code used for " << na->nc->display << " from " << req->GetAddress()
				<< (second ? "" : " (two-step code still needed)");
			if (second)
				req->SetSecondFactorDone();
			req->Success(this, na);
			return;
		}
	}
};

MODULE_INIT(NFForum)
