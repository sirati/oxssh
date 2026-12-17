#include "nix/store/oxssh-rich-transport.hh"

#include <cassert>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

using namespace nix;

int main()
{
    unsetenv("OXSSH_RICH");
    unsetenv("OXSSH_APP_TRANSPORT_SOCK");
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    auto number = std::to_string(pair[0]);
    for (auto bad : {number + "junk", " " + number, "+" + number, number + "000000000000000"}) {
        setenv("OXSSH_RICH_FD", bad.c_str(), 1);
        assert(!detectDaemonRichTransportFd());
        discardInheritedDaemonRichTransportFd();
        assert(fcntl(pair[0], F_GETFD) == 0);
    }

    for (int type : {int(SOCK_STREAM), int(SOCK_DGRAM)}) {
        AutoCloseFD unconnected{socket(AF_UNIX, type, 0)};
        assert(unconnected);
        setenv("OXSSH_RICH_FD", std::to_string(unconnected.get()).c_str(), 1);
        assert(!detectDaemonRichTransportFd());
        assert(!OxRichChannel::createDaemon(unconnected.get()));
        assert(fcntl(unconnected.get(), F_GETFD) == 0);
    }

    setenv("OXSSH_RICH_FD", number.c_str(), 1);
    auto fd = detectDaemonRichTransportFd();
    assert(fd.get() == pair[0]);
    assert(fcntl(fd.get(), F_GETFD) == FD_CLOEXEC);
    auto channel = OxRichChannel::createDaemon(fd.get());
    assert(channel && channel->fd() != fd.get());
    assert(fcntl(channel->fd(), F_GETFD) == FD_CLOEXEC);
    fd.close();
    assert(fcntl(channel->fd(), F_GETFD) == FD_CLOEXEC);

    // A caller-supplied Source has no authorized local path for regeneration.
    auto request = encodeOxFrame(0, 0, OxRecordType::Refill, encodeOxSplicePayload(1, 0, 1));
    assert(write(pair[1], request.data(), request.size()) == ssize_t(request.size()));
    try {
        channel->drainCredits();
        assert(false);
    } catch (const Error & e) {
        assert(std::string(e.what()).find("no regeneration handler") != std::string::npos);
        assert(!channel->good());
    }

    setenv("OXSSH_RICH_FD", std::to_string(pair[1]).c_str(), 1);
    setenv("OXSSH_RICH", "0", 1);
    assert(!detectDaemonRichTransportFd());
    assert(fcntl(pair[1], F_GETFD) == -1 && errno == EBADF);
}
