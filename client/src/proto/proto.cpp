#include "proto.hpp"

namespace proto {

const char* to_string(Error e) {
    switch (e) {
        case Error::ok:
            return "ok";
        case Error::too_short:
            return "too_short";
        case Error::too_long:
            return "too_long";
        case Error::not_session:
            return "not_session";
        case Error::empty_frame:
            return "empty_frame";
        case Error::too_many:
            return "too_many";
        case Error::bad_name:
            return "bad_name";
        case Error::wrong_type:
            return "wrong_type";
        case Error::bad_length:
            return "bad_length";
    }
    return "?";
}

}
