#include "netguard_ctl/control_plane.hpp"

#include <cstring>
#include <sstream>
#include <utility>

namespace netguard_ctl {

void HttpResponder::reply(HttpResponse resp) {
    if (replied_ || !send_fn_) {
        return;
    }
    replied_ = true;
    send_fn_(std::move(resp));
}

ControlPlaneServer::ControlPlaneServer(ControlPlaneConfig config)
    : config_(std::move(config)) {
    logger_ = std::make_unique<AsyncLogger>(config_.logger);
}

ControlPlaneServer::~ControlPlaneServer() {
    if (started_.load(std::memory_order_acquire) && !stopped_.load(std::memory_order_acquire)) {
        stop();
    }
}

void ControlPlaneServer::start() {
    if (started_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    // Pre-register one dedicated SPSC producer queue per I/O Reactor + main Reactor.
    const std::size_t io_n = config_.server.io_threads;
    const std::size_t total_producers = (io_n == 0) ? 1 : (io_n + 1);
    for (std::size_t i = 0; i < total_producers; ++i) {
        (void)logger_->registerProducer();
    }
    logger_->start();

    EventLoopOptions main_opts{};
    main_opts.timer_tick_ms = config_.main_timer_tick_ms;
    main_opts.wheel_size = config_.server.sub_loop_options.wheel_size;

    main_loop_thread_ = std::make_unique<EventLoopThread>(
        main_opts, "main-reactor", config_.accept_cpu_pin);
    main_loop_ = main_loop_thread_->startLoop();

    server_ = std::make_unique<TcpServer>(main_loop_, config_.server);
    server_->setConnectionCallback([this](TcpConnectionPtr conn) { onConnection(std::move(conn)); });
    server_->setMessageCallback([this](TcpConnectionPtr conn, Buffer* buf) {
        onMessage(std::move(conn), buf);
    });
    server_->setHalfCloseCallback([this](TcpConnectionPtr conn) { onHalfClose(std::move(conn)); });

    // Map each Reactor EventLoop* to its exclusive SPSC producer ID BEFORE Acceptor::listen().
    std::mutex map_mu;
    std::size_t next_pid = 0;
    if (io_n > 0) {
        // Reserve producer id = io_n for main_loop_.
        loop_to_producer_[main_loop_] = io_n;
    }
    server_->setThreadInitCallback([this, &map_mu, &next_pid](EventLoop* lp) {
        std::lock_guard<std::mutex> lk(map_mu);
        loop_to_producer_[lp] = next_pid++;
    });

    server_->start();
}

void ControlPlaneServer::stop(std::chrono::milliseconds graceful_drain_timeout) {
    if (!started_.load(std::memory_order_acquire)) {
        return;
    }
    if (stopped_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    // Steps 1-4: Stop Acceptor, close connections, quit & join all Sub-Reactors.
    if (server_) {
        server_->stop(graceful_drain_timeout);
    }

    // Quit & join main Reactor thread so 100% of producer threads have finished pushing.
    if (main_loop_thread_) {
        main_loop_thread_->stopAndJoin();
    }

    // Steps 5-6: Release-store producers_done_, ring logger doorbell, drain SPSC queues, join.
    if (logger_) {
        logger_->stop();
    }
}

std::size_t ControlPlaneServer::producerIdForLoop(EventLoop* loop) const noexcept {
    auto it = loop_to_producer_.find(loop);
    if (it != loop_to_producer_.end()) {
        return it->second;
    }
    return 0;
}

void ControlPlaneServer::onConnection(TcpConnectionPtr conn) {
    if (conn->isConnected()) {
        auto sess = std::make_shared<ConnectionSession>(config_.http);
        conn->setContext(sess);
        if (config_.logger.mode != LogMode::kOff && !config_.log_per_request) {
            logger_->log(producerIdForLoop(conn->getLoop()),
                         LogLevel::kInfo,
                         conn->id(),
                         100,
                         0,
                         "conn_open");
        }
    } else {
        if (config_.logger.mode != LogMode::kOff && !config_.log_per_request) {
            logger_->log(producerIdForLoop(conn->getLoop()),
                         LogLevel::kInfo,
                         conn->id(),
                         101,
                         0,
                         "conn_close");
        }
    }
}

void ControlPlaneServer::onMessage(TcpConnectionPtr conn, Buffer* buf) {
    auto sess = std::static_pointer_cast<ConnectionSession>(conn->context());
    if (!sess) {
        sess = std::make_shared<ConnectionSession>(config_.http);
        conn->setContext(sess);
    }

    if (sess->closing_after_response) {
        buf->retrieveAll();
        return;
    }

    // Contract C5: Lock protocol strictly after first 4 bytes; never re-detect afterward.
    if (sess->proto == Protocol::kUndetermined) {
        if (buf->readableBytes() < 4) {
            if (buf->readableBytes() > 0) {
                conn->armAssemblyDeadline();
            }
            return;
        }
        const std::string_view prefix(buf->peek(), 4);
        if (prefix == "NG01") {
            sess->proto = Protocol::kBinary;
        } else if (prefix == "GET " || prefix == "POST" || prefix == "HEAD" ||
                   prefix == "PUT " || prefix == "DELE" || prefix == "PATC" ||
                   prefix == "OPTI") {
            sess->proto = Protocol::kHttp;
        } else {
            conn->forceClose();
            return;
        }
    }

    if (sess->proto == Protocol::kBinary) {
        processBinary(conn, sess, buf);
    } else {
        processHttp(conn, sess, buf);
    }
}

void ControlPlaneServer::onHalfClose(TcpConnectionPtr conn) {
    auto sess = std::static_pointer_cast<ConnectionSession>(conn->context());
    if (!sess) {
        conn->shutdown();
        return;
    }

    Buffer* buf = conn->inputBuffer();
    if (sess->proto == Protocol::kUndetermined && buf->readableBytes() > 0) {
        // Incomplete protocol prefix at EOF -> protocol error close.
        conn->forceClose();
        return;
    }

    if (sess->proto == Protocol::kBinary) {
        if (buf->readableBytes() > 0) {
            // Contract C5: Incomplete binary frame at EOF -> protocol error close, no half frame.
            conn->forceClose();
            return;
        }
        conn->shutdown();
        return;
    }

    // HTTP peer half-close: if there are already responses in-flight or output draining,
    // allow them to finish draining cleanly before sending FIN (Muse C04).
    if (sess->in_flight_http == 0) {
        conn->shutdown();
    } else {
        sess->closing_after_response = true;
    }
}

void ControlPlaneServer::processBinary(const TcpConnectionPtr& conn,
                                       const std::shared_ptr<ConnectionSession>& sess,
                                       Buffer* buf) {
    (void)sess;
    while (buf->readableBytes() > 0 && conn->isConnected()) {
        BinaryFrame frame;
        const BinaryParseResult res = parseBinaryFrame(buf, config_.binary, &frame);
        if (res == BinaryParseResult::kIncomplete) {
            conn->armAssemblyDeadline();
            return;
        }
        if (res == BinaryParseResult::kProtocolError) {
            conn->forceClose();
            return;
        }

        // Complete frame received.
        conn->disarmAssemblyDeadline();
        binary_frames_total_.fetch_add(1, std::memory_order_relaxed);

        if (config_.log_per_request) {
            logger_->log(producerIdForLoop(conn->getLoop()),
                         LogLevel::kInfo,
                         conn->id(),
                         frame.type,
                         frame.payload.size(),
                         "bin_req");
        }

        if (custom_binary_handler_) {
            custom_binary_handler_(conn, frame);
        } else if (frame.type == BinaryFrame::kTypeEchoRequest) {
            // Contract C5: M1-M2 type=1 echoes type=2 with identical payload.
            std::string wire = encodeBinaryFrame(
                BinaryFrame::kTypeEchoResponse, 0, frame.payload);
            conn->send(std::move(wire));
        } else if (frame.type == BinaryFrame::kTypeAlertIngest) {
            {
                std::lock_guard<std::mutex> lk(state_mutex_);
                if (alerts_.size() >= 1024) {
                    alerts_.erase(alerts_.begin());
                }
                alerts_.push_back(frame.payload);
            }
            std::string ack = encodeBinaryFrame(BinaryFrame::kTypePolicyAck, 0, "ok");
            conn->send(std::move(ack));
        } else {
            // Echo unknown valid types back as type=2 or close? Keep protocol clean: echo for type=1 only.
            std::string wire = encodeBinaryFrame(
                BinaryFrame::kTypeEchoResponse, 0, frame.payload);
            conn->send(std::move(wire));
        }

        if (!conn->isConnected()) {
            return;
        }
    }

    if (buf->readableBytes() > 0) {
        conn->armAssemblyDeadline();
    } else {
        conn->disarmAssemblyDeadline();
    }
}

void ControlPlaneServer::processHttp(const TcpConnectionPtr& conn,
                                     const std::shared_ptr<ConnectionSession>& sess,
                                     Buffer* buf) {
    while (buf->readableBytes() > 0 && conn->isConnected() && !sess->closing_after_response) {
        // Contract C5: Pipeline parsed-unreplied cap = 16 -> pause EPOLLIN & stop parsing.
        if (sess->in_flight_http >= config_.http_pipeline_high) {
            conn->pauseRead();
            return;
        }

        HttpRequest req;
        const HttpParseStatus st = sess->http_parser.parse(buf, &req);
        if (st == HttpParseStatus::kIncomplete) {
            conn->armAssemblyDeadline();
            return;
        }
        if (st == HttpParseStatus::kError) {
            sendHttpErrorAndClose(conn, sess, sess->http_parser.errorStatusCode());
            return;
        }

        // Complete HTTP request parsed!
        conn->disarmAssemblyDeadline();
        http_requests_total_.fetch_add(1, std::memory_order_relaxed);

        const uint64_t seq = sess->next_req_seq++;
        const bool head_only = (req.method == "HEAD");
        const bool keep_alive = req.keep_alive;
        sess->in_flight_http += 1;

        if (!keep_alive) {
            sess->closing_after_response = true;
            buf->retrieveAll();
        }

        if (config_.log_per_request) {
            logger_->log(producerIdForLoop(conn->getLoop()),
                         LogLevel::kInfo,
                         conn->id(),
                         200,
                         req.body.size(),
                         req.target);
        }

        if (custom_http_handler_) {
            std::weak_ptr<TcpConnection> weak_conn = conn;
            std::weak_ptr<ConnectionSession> weak_sess = sess;
            EventLoop* loop = conn->getLoop();
            HttpResponder responder([this, loop, weak_conn, weak_sess, seq, head_only, keep_alive](
                                        HttpResponse resp) {
                auto deliver = [this,
                                weak_conn,
                                weak_sess,
                                seq,
                                head_only,
                                keep_alive,
                                r = std::move(resp)]() mutable {
                    auto c = weak_conn.lock();
                    auto s = weak_sess.lock();
                    if (!c || !s || !c->isConnected()) {
                        return;
                    }
                    finishHttpReply(c, s, seq, head_only, keep_alive, std::move(r));
                };
                loop->runInLoop(std::move(deliver));
            });

            custom_http_handler_(conn, std::move(req), std::move(responder));
        } else {
            HttpResponse resp = handleDefaultHttpRoute(req);
            finishHttpReply(conn, sess, seq, head_only, keep_alive, std::move(resp));
        }

        if (!conn->isConnected() || sess->closing_after_response) {
            return;
        }
        if (sess->in_flight_http >= config_.http_pipeline_high) {
            conn->pauseRead();
            return;
        }
    }

    if (buf->readableBytes() > 0 && !sess->closing_after_response) {
        conn->armAssemblyDeadline();
    } else {
        conn->disarmAssemblyDeadline();
    }
}

void ControlPlaneServer::finishHttpReply(const TcpConnectionPtr& conn,
                                         const std::shared_ptr<ConnectionSession>& sess,
                                         uint64_t seq,
                                         bool head_only,
                                         bool keep_alive,
                                         HttpResponse resp) {
    resp.keep_alive = keep_alive;
    sess->ready_replies.push_back(QueuedReply{seq, std::move(resp), head_only, keep_alive});

    while (conn->isConnected()) {
        std::size_t found_idx = sess->ready_replies.size();
        for (std::size_t i = 0; i < sess->ready_replies.size(); ++i) {
            if (sess->ready_replies[i].seq == sess->next_send_seq) {
                found_idx = i;
                break;
            }
        }
        if (found_idx == sess->ready_replies.size()) {
            break;
        }
        QueuedReply item = std::move(sess->ready_replies[found_idx]);
        if (found_idx + 1 != sess->ready_replies.size()) {
            sess->ready_replies[found_idx] = std::move(sess->ready_replies.back());
        }
        sess->ready_replies.pop_back();
        sess->next_send_seq += 1;
        if (sess->in_flight_http > 0) {
            sess->in_flight_http -= 1;
        }

        std::string wire = item.response.serialize(item.head_only);
        conn->send(std::move(wire));

        if (!item.keep_alive || (conn->isPeerHalfClosed() && sess->in_flight_http == 0)) {
            sess->closing_after_response = true;
            conn->shutdown();
            return;
        }
    }

    // Resume reading when parsed-unreplied drops to or below resume threshold (8).
    // Immediately continue parsing bytes already in input_buffer_ so we don't fire a redundant
    // readv() -> EAGAIN cycle when the pipeline refills straight back to high water (16).
    if (!sess->closing_after_response && conn->isReadPaused() &&
        sess->in_flight_http <= config_.http_pipeline_resume) {
        conn->resumeRead();
        if (conn->inputBuffer()->readableBytes() > 0 && !sess->draining_buffered) {
            sess->draining_buffered = true;
            struct DrainGuard {
                bool* flag;
                ~DrainGuard() { *flag = false; }
            } dg{&sess->draining_buffered};
            processHttp(conn, sess, conn->inputBuffer());
        }
    }
}

void ControlPlaneServer::sendHttpErrorAndClose(const TcpConnectionPtr& conn,
                                               const std::shared_ptr<ConnectionSession>& sess,
                                               int status_code) {
    sess->closing_after_response = true;
    conn->inputBuffer()->retrieveAll();

    std::string reason = "Bad Request";
    if (status_code == 413) {
        reason = "Payload Too Large";
    } else if (status_code == 431) {
        reason = "Request Header Fields Too Large";
    }

    HttpResponse resp = HttpResponse::makeError(status_code, reason, reason + "\n");
    conn->send(resp.serialize(false));
    conn->shutdown();
}

HttpResponse ControlPlaneServer::handleDefaultHttpRoute(const HttpRequest& req) {
    HttpResponse resp;
    resp.status_code = 200;
    resp.reason = "OK";
    resp.keep_alive = req.keep_alive;

    if ((req.method == "GET" || req.method == "HEAD") && req.target == "/healthz") {
        resp.content_type = "text/plain";
        resp.body = "ok\n";
        return resp;
    }

    if ((req.method == "GET" || req.method == "HEAD") && req.target == "/api/v1/alerts") {
        resp.content_type = "application/json";
        std::lock_guard<std::mutex> lk(state_mutex_);
        if (alerts_.empty()) {
            resp.body = "[]\n";
        } else {
            std::string out = "[";
            for (std::size_t i = 0; i < alerts_.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                }
                out.append(alerts_[i]);
            }
            out.append("]\n");
            resp.body = std::move(out);
        }
        return resp;
    }

    if ((req.method == "GET" || req.method == "HEAD") && req.target == "/metrics") {
        resp.content_type = "text/plain; version=0.0.4";
        std::ostringstream oss;
        oss << "netguard_ctl_up 1\n"
            << "netguard_ctl_connections " << connectionCount() << "\n"
            << "netguard_ctl_http_requests_total " << httpRequestsTotal() << "\n"
            << "netguard_ctl_binary_frames_total " << binaryFramesTotal() << "\n"
            << "netguard_ctl_high_water_total " << highWaterTotal() << "\n"
            << "netguard_ctl_accept_emfile_total " << acceptEmfileTotal() << "\n"
            << "netguard_ctl_log_drop_total "
            << (logger_ ? logger_->logDropTotal() : 0ULL) << "\n";
        resp.body = oss.str();
        return resp;
    }

    if (req.method == "POST" && req.target == "/api/v1/allowlist") {
        if (!req.body.empty()) {
            std::lock_guard<std::mutex> lk(state_mutex_);
            if (allowlist_.size() >= 1024) {
                allowlist_.erase(allowlist_.begin());
            }
            allowlist_.push_back(req.body);
        }
        resp.content_type = "text/plain";
        resp.body = "ok\n";
        return resp;
    }

    resp.status_code = 404;
    resp.reason = "Not Found";
    resp.body = "not found\n";
    return resp;
}

uint16_t ControlPlaneServer::boundPort() const noexcept {
    return server_ ? server_->boundPort() : 0;
}

std::size_t ControlPlaneServer::connectionCount() const noexcept {
    return server_ ? server_->connectionCount() : 0;
}

uint64_t ControlPlaneServer::highWaterTotal() const noexcept {
    return server_ ? server_->highWaterTotal() : 0;
}

uint64_t ControlPlaneServer::acceptEmfileTotal() const noexcept {
    return server_ ? server_->acceptEmfileTotal() : 0;
}

}  // namespace netguard_ctl
