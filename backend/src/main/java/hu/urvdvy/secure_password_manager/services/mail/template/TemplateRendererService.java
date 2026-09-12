package hu.urvdvy.secure_password_manager.services.mail.template;

import java.util.Map;

public interface TemplateRendererService {

    String render(String templatePath, Map<String, Object> model);
}
