package hu.urvdvy.secure_password_manager.services.mail.template;

import java.io.IOException;
import java.io.StringWriter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.springframework.stereotype.Service;

import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateBooleanModel;
import freemarker.template.TemplateException;
import freemarker.template.TemplateMethodModelEx;
import freemarker.template.TemplateModel;
import freemarker.template.TemplateModelException;
import freemarker.template.TemplateNumberModel;
import freemarker.template.TemplateScalarModel;
import hu.urvdvy.secure_password_manager.exceptions.TemplateRenderingException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class FreeMarkerTemplateRendererService implements TemplateRendererService {

    private static final String TRANSLATION_METHOD_NAME = "t";

    private final Configuration freeMarkerConfiguration;
    private final LocalizationService ls;

    @Override
    public String render(String templatePath, Map<String, Object> model) {
        Objects.requireNonNull(templatePath, "Template path must not be null");
        Objects.requireNonNull(model, "Model must not be null");

        Map<String, Object> dataModel = new HashMap<>(model);
        dataModel.put(TRANSLATION_METHOD_NAME, new MessageMethod(ls));

        try (StringWriter rendered = new StringWriter()) {
            Template template = freeMarkerConfiguration.getTemplate(templatePath);
            template.process(dataModel, rendered);
            return rendered.toString();
        } catch (IOException | TemplateException e) {
            throw new TemplateRenderingException("Failed to render the '" + templatePath + "' template.", e);
        }
    }

    @RequiredArgsConstructor
    private static final class MessageMethod implements TemplateMethodModelEx {

        private final LocalizationService ls;

        @Override
        public Object exec(@SuppressWarnings("rawtypes") List arguments) throws TemplateModelException {
            List<?> parameters = arguments;
            if (parameters == null || parameters.isEmpty()) {
                throw new TemplateModelException("The message method requires a message code.");
            }

            Object firstParameter = toJavaValue((TemplateModel) parameters.getFirst());
            if (!(firstParameter instanceof String messageCode)) {
                throw new TemplateModelException(
                        "The message method requires a message code as its first argument, but got: " + firstParameter);
            }

            return ls.t(messageCode, toArguments(parameters));
        }

        private static Object[] toArguments(List<?> parameters) throws TemplateModelException {
            if (parameters.size() < 2) {
                return null;
            }

            Object[] arguments = new Object[parameters.size() - 1];
            for (int i = 1; i < parameters.size(); i++) {
                arguments[i - 1] = toJavaValue((TemplateModel) parameters.get(i));
            }
            return arguments;
        }

        private static Object toJavaValue(TemplateModel value) throws TemplateModelException {
            if (value == null) {
                return null;
            }
            if (value instanceof TemplateScalarModel scalar) {
                return scalar.getAsString();
            }
            if (value instanceof TemplateNumberModel number) {
                return number.getAsNumber();
            }
            if (value instanceof TemplateBooleanModel bool) {
                return bool.getAsBoolean();
            }
            return value.toString();
        }
    }
}
