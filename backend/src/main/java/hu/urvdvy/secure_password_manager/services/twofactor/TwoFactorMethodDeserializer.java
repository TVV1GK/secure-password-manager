package hu.urvdvy.secure_password_manager.services.twofactor;

import org.springframework.boot.jackson.JacksonComponent;

import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.InvalidEnumLikeValueException;
import lombok.RequiredArgsConstructor;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.ValueDeserializer;

@JacksonComponent
@RequiredArgsConstructor
public class TwoFactorMethodDeserializer extends ValueDeserializer<TwoFactorMethod> {

    private final TwoFactorMethodRegistry registry;

    @Override
    public TwoFactorMethod deserialize(JsonParser parser, DeserializationContext context) throws JacksonException {
        if (parser.hasToken(JsonToken.VALUE_NULL)) {
            return null;
        }
        if (!parser.hasToken(JsonToken.VALUE_STRING)) {
            throw new InvalidEnumLikeValueException(parser, TwoFactorMethod.class, registry.names());
        }

        try {
            return registry.require(parser.getString());
        } catch (ApiException _) {
            throw new InvalidEnumLikeValueException(parser, TwoFactorMethod.class, registry.names());
        }
    }
}
