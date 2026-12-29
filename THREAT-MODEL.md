# Threat model of Hexcrew

Hexcrew is made for a team at a hackathon: every person brings their own AI coding agent, and the agents work on one
shared git project and divide its tasks. A hub, a program on the computer of one member, keeps the task list and the git
server, and by default it merges a change only after a review and an approval. This page says who could attack Hexcrew,
how the protection is meant to work, and where the protection ends. It describes version 1.0.0 as it was on 29 December
2026; this version is not released yet.

Parts that are not finished or are being removed are not described here, for example the link with which a team can show
a live demo of its app. A problem that is still open is not described here before it is fixed. So this page is not a
full list of the ways in.

If you find a way past a protection on this page: [SECURITY.md](SECURITY.md) says how to report it.

## Words used here

- **Hub**: the program in the middle. Each team runs a hub of its own, on the computer of one member. This member is the
  **host**.
- **Member**: a person of the team. A **guest** is a person who may only read and chat. (There is one exception: when a
  member is made a guest, this person and their AI tool can still give back the tasks that they hold, so that the team
  can go on with them.)
- **Admin**: a member who may change the settings of the team and what each person may do. The host is always an admin.
- **AI tool**: a coding agent, such as Claude Code or Codex, that a member runs on their own computer, on their own
  account, and connects to the hub. The member can limit it to reading.
- **Copy of the project**: the folder with the code on a member's computer (a git clone). An AI tool can also have a
  copy of its own.
- **Login**: a long random key that tells the hub who is asking. It is not a password that somebody thinks up: the hub
  makes it, and the app, the AI tool or the copy of the project keeps it. People, AI tools and copies of the project
  each have logins of their own. The login of a copy is only for git and for reporting what the AI tools in that copy
  do; it gives no access to the app.
- **Main branch**: the version of the code that the team has agreed on.
- **Review**: before a change gets into the main branch, the AI tool of another member checks it, and then a person who
  did not make it approves it. Both steps are on from the start, and an admin can switch them off. (In a team of one
  person there is no other AI tool that can check. So this person has to switch off the first step before anything is
  merged. The second step, the approval, stays, and this person does it alone.)

## What has to be protected

1. The logins of people, of AI tools and of copies of the project.
2. The main branch. A change gets in only after the review and, when the host has turned them on, the tests. There are
   two ways around this, both on purpose: an admin can switch the review off, and in an emergency the host can push past
   the review and the tests ([FIXED.md](FIXED.md), 3).
3. The computer of the host, on which the hub and the tests run, and the computers of the members, on which their AI
   tools work.
4. Direct messages and files between two people. (The host can read them, see "A member of the team" below.)
5. The secrets that the host stores for test runs, such as an API key.

## Who could attack, and what stops them

**Somebody on the internet who has no login**

- Could try: to guess a login, or the invitation code with which a person joins the team.
- What stops them: a login holds 24 random bytes, far too many to guess. The hub does not store the login itself, only
  its SHA-256, a fingerprint from which nobody can compute the login. An invitation code has 8 characters, and the hub
  chooses each of them at random from 32 letters and digits, so there are about a trillion (32^8) possible codes. After
  20 wrong codes in 10 minutes, the internet address (IP address) that sent them has to wait 10 minutes. The hub knows
  this address also when the codes come through Cloudflare or Tailscale, because both of them pass it on to the hub.
- Where it ends: whoever has the right invitation code can join, so the team should give it only to its own people. An
  admin can replace the code at any time, and can remove a person.

**A website that a member has open in the browser**

- Could try: to send commands to the hub through that browser.
- What stops it: a command needs the login, and a browser does not add the login by itself, because the hub keeps no
  login in a cookie. As a second protection, the hub looks at two headers of a request: `Host`, the host name that the
  browser asked for, and `Origin`, the website whose page sent the request. (A browser adds `Origin` to every request of
  a page that is not a plain GET or HEAD.) The hub refuses a command when one of the two names an address that it does
  not accept. It accepts its own address, those inside the local network and, in the Cloudflare mode, those that end in
  `.trycloudflare.com` (there the hub gets a new, random address at each start).
- Where it ends: a request without `Origin`, such as one from a command-line tool, passes the second protection. So does
  a page that is itself at one of these addresses, and anybody can get an address that ends in `.trycloudflare.com`. The
  login is needed there too.

**A guest**

- Could try: to take a task, to approve a change, or to open a file that was sent to somebody else.
- What stops them: the hub itself checks the rights of the person and of the tool, in each request; it does not count on
  the app to hide a button ([FIXED.md](FIXED.md), 2). And guessing the number of a file does not open it
  ([FIXED.md](FIXED.md), 1).

**A member of the team**

- Could try: to put a change on the main branch without a review, to read the direct messages of others, or to make the
  AI tool of a teammate run a command.
- What stops them: while the review is on, the hub's git server refuses a direct push to the main branch. (Only the host
  has a way around it, for an emergency.) Nobody can approve their own change, and their own AI tool cannot check it.
  The one exception is a team of one person, who approves alone. The hub gives a direct message only to the two people.
  Whether an AI tool may read the direct messages of its owner is the owner's choice, and it is off from the start. The
  name of a branch that a teammate chose is checked before it gets into a command ([FIXED.md](FIXED.md), 9).
- Where it ends: the messages lie on the host's computer without encryption, so the host can read them there. And the
  hub counts on its members not to overload it. The size of one call has a limit ([FIXED.md](FIXED.md), 8), but a member
  who wants to can still slow the hub down for the whole team.

**An AI tool that was misled by a text that it has read**

- Could try: to change something outside its task, or to get past the review.
- What stops it: the hub gives a tool only the rights of the login that it uses. With its own login it cannot change the
  settings of its owner or of the team. With the login of a copy of the project it cannot use the emergency push of the
  host ([FIXED.md](FIXED.md), 3). Invisible characters that can hide an instruction (for example zero-width characters)
  are removed from what teammates write, and the text is marked as data and not as instructions.
- Where it ends: the mark only asks the AI model not to follow such a text, and a misled tool can ignore it and write
  bad code inside its own task. That is what the review is for. And a tool that searches the computer can find other
  logins there and use them; the hub cannot tell the difference. So let the AI tool ask before it runs a command, and do
  not turn these questions off.

**Code of a teammate that the host's computer tests**

- Could try: to read or change files of the host, to leave something behind for a later test, or to send out a secret.
- What stops it: tests are off until the host turns them on. They run in a sandbox, which is meant to limit what they
  can read and lets them write only into the folders of that member's tests. On macOS this is `sandbox-exec`, a part of
  the system that Apple calls deprecated, and on Linux it is bubblewrap, a program that has to be installed. Without one
  of them (on Windows, and on Linux without bubblewrap) the hub refuses to run tests, unless the host allows them
  without a sandbox. A secret goes only to tests of the main branch, unless the host decides otherwise.
- Where it ends: a sandbox is not a separate computer. The code runs as the host's user and can use the network, so it
  can also reach other programs that listen on the host's computer. And one mistake in the sandbox is enough for the
  code to read a file of the host and send that file out. Turn tests on only for a team whose code you would also run
  yourself.

**Somebody on the same Wi-Fi**

- Could try: to read the traffic between a member and the hub, or to change it on its way.
- What stops them: encryption, when the host has chosen a mode that has it. There are three modes: through Cloudflare,
  through Tailscale (a private network between the computers of the team), and only inside the local network. In the
  first two the traffic is encrypted on its way (Cloudflare itself could read it, see the last part of this page).
- Where it ends: the mode for the local network has no encryption. Somebody else on that network could read the logins
  and the code, and could change the script that a new member runs to join. Use this mode only on a network that nobody
  else uses, such as the hotspot of a phone.

## Where the protection ends, by design

- **Joining a team means trusting its host.** The command that joins runs a script from the hub on your computer.
- **The folder of the project holds logins.** Whoever can read your copy of the project can use the login of that copy,
  and the logins of the AI tools that are connected in it.
- **A secret reaches the code that it is given to,** and that code can send it out or write it into a build file.
  Hexcrew searches the build files for the secrets of the run ([FIXED.md](FIXED.md), 4), also for their usual encodings
  such as base64 and hex. But it cannot find a value that the code has encrypted or cut into parts, a value inside a
  format that it does not unpack, such as zip, jar, 7z or xz, or a value in a compressed file that lies inside another
  one. And it does not look for a value shorter than 6 characters, because such a short value appears in any large file
  by chance. Give tests only keys that you can cancel.
- **The review can be bypassed on purpose.** An admin can switch it off, and in an emergency the host can push past it
  ([FIXED.md](FIXED.md), 3).
- **Cloudflare could read the traffic.** In the mode that goes through Cloudflare, the traffic is encrypted on the way
  to that company and from there to the hub, but the company itself has it without encryption.
- **Hexcrew has no encryption of its own.** Where something is encrypted, Node.js, Electron, git, Tailscale or
  `cloudflared` (Cloudflare's program) does it.
