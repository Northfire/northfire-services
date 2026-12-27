/* Recent additions and changes built by Kyle Bargman, link@northfire.org, 2026-12-27. */
/*
 * Northfire Services: nf_signup - making an account from the Northfire app
 * (northfire.chat), confirmed by email before it can sign in.
 *
 * Built by Kyle Bargman, link@northfire.org, 2026-12-27, for the Northfire IRC Network.
 *
 * The sign-up page (northfire.chat/signup.php) checks its captcha and how often
 * the visitor's address has signed up, then asks, through the relay (nf-anope-rpcd):
 *
 *   northfire.signupStart   <nick> <password> <email> <address>
 *       makes the account, unconfirmed, and emails a 6-digit code
 *   northfire.signupConfirm <nick> <code>
 *       confirms it (three wrong codes and a new one has to be sent)
 *   northfire.signupResend  <nick>
 *       a new code for an unconfirmed account (once a minute, five a day)
 *
 * The code is kept where NickServ REGISTER keeps its confirmation code
 * ("passcode"), so it survives a restart and NickServ CONFIRM REGISTER takes it
 * too; an account nobody confirms goes when ns_register's unconfirmedexpire
 * says (a day). Until it is confirmed nobody signs in to it: SASL is refused and
 * IDENTIFY gives no network login (stock Services), so the app confirms it here first.
 *
 *   module { name = "nf_signup"; maxperemail = 2; }
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "module.h"
#include "modules/nickserv/service.h"
#include "modules/operserv/forbid.h"
#include "modules/rpc.h"
#include "mail.h"

namespace
{
	enum
	{
		ERR_NICK_TAKEN = RPC::ERR_CUSTOM_START + 20,
		ERR_NICK_BAD = RPC::ERR_CUSTOM_START + 21,
		ERR_EMAIL_BAD = RPC::ERR_CUSTOM_START + 22,
		ERR_EMAIL_USED = RPC::ERR_CUSTOM_START + 23,
		ERR_PASSWORD_BAD = RPC::ERR_CUSTOM_START + 24,
		ERR_TOO_MANY = RPC::ERR_CUSTOM_START + 25,
		ERR_NOT_SENT = RPC::ERR_CUSTOM_START + 26,
		ERR_NO_SIGNUP = RPC::ERR_CUSTOM_START + 27,
		ERR_BAD_CODE = RPC::ERR_CUSTOM_START + 28,
		ERR_CLOSED = RPC::ERR_CUSTOM_START + 29,
	};

	const unsigned CODE_TRIES = 3;
	const unsigned MIN_PASSWORD = 8;
	const size_t SIGNUPS_PER_ADDRESS = 3;     /* an hour */
	unsigned max_per_email = 2;

	std::map<Anope::string, unsigned> tries;                       /* account (lower case) -> wrong codes */
	std::map<Anope::string, std::vector<time_t>> sends;            /* account (lower case) -> codes sent */
	std::map<Anope::string, std::vector<time_t>> by_address;       /* address -> accounts made */
	Mail::Template signupmail("signup_code");
	bool signupmail_ok = false;

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: forget what is older than a day */
	void Expire()
	{
		const auto day = Anope::CurTime - 86400;
		for (auto *m : { &sends, &by_address })
		{
			for (auto it = m->begin(); it != m->end();)
			{
				auto &v = it->second;
				v.erase(std::remove_if(v.begin(), v.end(), [&](time_t t) { return t < day; }), v.end());
				it = v.empty() ? m->erase(it) : std::next(it);
			}
		}
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: a fresh 6-digit code, kept as ns_register's passcode */
	Anope::string NewCode(NickCore *nc)
	{
		const auto code = Anope::Format("%06u", static_cast<unsigned>(Anope::RandomNumber()) % 1000000U);
		nc->Extend<Anope::string>("passcode", code);
		tries.erase(nc->display.lower());
		return code;
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: email the code; false if it couldn't go */
	bool SendCode(NickCore *nc, const Anope::string &code)
	{
		const auto expiry = Config->GetModule("ns_register").Get<time_t>("unconfirmedexpire", "1d");
		Anope::map<Anope::string> vars = {
			{ "nick",   nc->display },
			{ "code",   code },
			{ "expiry", Anope::Duration(expiry, nc) },
		};
		bool sent;
		if (signupmail_ok)
			sent = signupmail.Send(nc, vars);
		else
			sent = Mail::Send(nc, "Confirm your Northfire account",
				"Hello,\n\nWelcome to Northfire! To finish making your account " + nc->display + ", enter this code where Northfire asks for it:\n\n    " + code + "\n\n"
				"If you didn't make this account, ignore this email: it goes away by itself.\n\nNorthfire\nhttps://northfire.chat\n");
		if (sent)
			sends[nc->display.lower()].push_back(Anope::CurTime);
		return sent;
	}

	/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: the waiting (unconfirmed) account by this name */
	NickCore *Waiting(const Anope::string &nick)
	{
		auto *na = NickAlias::Find(nick);
		return na && na->nc->HasExt("UNCONFIRMED") ? na->nc : nullptr;
	}
}

/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: RPC northfire.signupStart <nick> <password> <email> <address> */
class SignupStartRPC final
	: public RPC::Event
{
public:
	SignupStartRPC(Module *o) : RPC::Event(o, "northfire.signupStart", 4) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		const auto &nick = request.data[0];
		const auto &pass = request.data[1];
		const auto &email = request.data[2];
		const auto &address = request.data[3];
		Expire();

		if (Anope::ReadOnly || Config->GetModule("ns_register").Get<const Anope::string>("registration").equals_ci("disable"))
			return request.Error(ERR_CLOSED, "Sign-up is closed right now"), true;
		if (!address.empty() && by_address[address].size() >= SIGNUPS_PER_ADDRESS)
		{
			auto &v = by_address[address];
			if (v.size() >= SIGNUPS_PER_ADDRESS && v[v.size() - SIGNUPS_PER_ADDRESS] + 3600 > Anope::CurTime)
				return request.Error(ERR_TOO_MANY, "Too many accounts made from here lately"), true;
		}

		if (nick.length() > IRCD->MaxNick || !IRCD->IsNickValid(nick) || (NickServ::service && NickServ::service->IsGuestNick(nick))
			|| BotInfo::Find(nick, true) || (OperServ::forbid_service && (OperServ::forbid_service->FindForbid(nick, OperServ::FT_NICK)
				|| OperServ::forbid_service->FindForbid(nick, OperServ::FT_REGISTER))))
			return request.Error(ERR_NICK_BAD, "That name can't be used"), true;
		if (Config->GetModule("nickserv").Get<bool>("restrictopernicks"))
			for (auto *o : Oper::opers)
				if (nick.find_ci(o->name) != Anope::string::npos)
					return request.Error(ERR_NICK_BAD, "That name can't be used"), true;
		if (NickAlias::Find(nick) || User::Find(nick, true))
			return request.Error(ERR_NICK_TAKEN, "That name is taken"), true;

		if (email.length() > 254 || !Mail::Validate(email) || (OperServ::forbid_service && OperServ::forbid_service->FindForbid(email, OperServ::FT_EMAIL)))
			return request.Error(ERR_EMAIL_BAD, "That email address can't be used"), true;
		size_t used = 0;
		for (const auto &[_, nc] : *NickCoreList)
			if (nc->email.equals_ci(email))
				used++;
		if (max_per_email && used >= max_per_email)
			return request.Error(ERR_EMAIL_USED, "That email already has accounts"), true;

		if (pass.length() < MIN_PASSWORD || pass.length() > 256 || pass.equals_ci(nick))
			return request.Error(ERR_PASSWORD_BAD, "Choose a longer password"), true;
		Anope::string encpass;
		if (!Anope::Encrypt(pass, encpass))
			return request.Error(ERR_NOT_SENT, "Try again later"), true;

		auto *nc = new NickCore(nick);
		auto *na = new NickAlias(nick, nc);
		nc->email = email;
		nc->pass = encpass;
		nc->Extend<bool>("UNCONFIRMED");
		const auto code = NewCode(nc);
		FOREACH_MOD(OnNickRegister, (nullptr, na, pass));

		if (!SendCode(nc, code))
		{
			delete na;  /* not a half-made account nobody can confirm */
			return request.Error(ERR_NOT_SENT, "The email couldn't be sent: try again in a few minutes"), true;
		}
		if (!address.empty())
			by_address[address].push_back(Anope::CurTime);
		Log(LOG_NORMAL, "signup") << "Sign-up from the Northfire app: " << na->nick << " (email: " << email << ", from " << (address.empty() ? "?" : address) << ")";
		request.Root().Reply("account", nc->display).Reply("sent", "email");
		return true;
	}
};

/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: RPC northfire.signupConfirm <nick> <code> */
class SignupConfirmRPC final
	: public RPC::Event
{
public:
	SignupConfirmRPC(Module *o) : RPC::Event(o, "northfire.signupConfirm", 2) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		auto *nc = Waiting(request.data[0]);
		if (!nc)
			return request.Error(ERR_NO_SIGNUP, "No account waiting to be confirmed by that name"), true;
		const auto lower = nc->display.lower();
		auto *passcode = nc->GetExt<Anope::string>("passcode");
		if (!passcode || passcode->empty())
			return request.Error(ERR_BAD_CODE, "Ask for a new code"), true;
		if (!Anope::TimingSafeEquals(*passcode, request.data[1].trim()))
		{
			if (++tries[lower] >= CODE_TRIES)
			{
				nc->Shrink<Anope::string>("passcode");
				tries.erase(lower);
				return request.Error(ERR_BAD_CODE, "Too many wrong codes: ask for a new one"), true;
			}
			return request.Error(ERR_BAD_CODE, "That code isn't right"), true;
		}
		tries.erase(lower);
		nc->Shrink<Anope::string>("passcode");
		nc->Shrink<bool>("UNCONFIRMED");
		/* no OnNickConfirm: its listeners need the user who confirmed, and here there is none (nothing listens to it today) */
		Log(LOG_NORMAL, "signup") << "Account confirmed from the Northfire app: " << nc->display;
		request.Root().Reply("account", nc->display);
		return true;
	}
};

/* Built by Kyle Bargman, link@northfire.org, 2026-12-27: RPC northfire.signupResend <nick> */
class SignupResendRPC final
	: public RPC::Event
{
public:
	SignupResendRPC(Module *o) : RPC::Event(o, "northfire.signupResend", 1) { }

	bool Run(RPC::ServiceInterface *iface, HTTP::Client *client, RPC::Request &request) override
	{
		Expire();
		auto *nc = Waiting(request.data[0]);
		if (!nc)
			return request.Error(ERR_NO_SIGNUP, "No account waiting to be confirmed by that name"), true;
		const auto &s = sends[nc->display.lower()];
		if ((!s.empty() && s.back() + 60 > Anope::CurTime) || s.size() >= 5)
			return request.Error(ERR_TOO_MANY, "Wait a minute before asking for another code"), true;
		if (!SendCode(nc, NewCode(nc)))
			return request.Error(ERR_NOT_SENT, "The email couldn't be sent: try again in a few minutes"), true;
		request.Root().Reply("account", nc->display).Reply("sent", "email");
		return true;
	}
};

class NFSignup final
	: public Module
{
	SignupStartRPC startrpc;
	SignupConfirmRPC confirmrpc;
	SignupResendRPC resendrpc;

public:
	NFSignup(const Anope::string &modname, const Anope::string &creator)
		: Module(modname, creator, THIRD)
		, startrpc(this)
		, confirmrpc(this)
		, resendrpc(this)
	{
		this->SetAuthor("Kyle Bargman");
		this->SetVersion("1.0");
	}

	void OnReload(Configuration::Conf &conf) override
	{
		max_per_email = conf.GetModule(this).Get<unsigned>("maxperemail", "2");
		try
		{
			signupmail.Reload(conf);
			signupmail_ok = conf.GetBlock("mail").Get<bool>("usemail");
		}
		catch (const ConfigException &ex)
		{
			signupmail_ok = false;
			Log(this) << "No mail:signup_code template, sending plain emails: " << ex.GetReason();
		}
	}
};

MODULE_INIT(NFSignup)
