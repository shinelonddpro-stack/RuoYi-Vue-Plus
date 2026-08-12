package org.dromara.web.controller;

import cn.hutool.core.util.ObjectUtil;
import cn.hutool.extra.spring.SpringUtil;
import org.dromara.common.core.constant.SystemConstants;
import org.dromara.common.core.domain.R;
import org.dromara.common.core.domain.model.LoginBody;
import org.dromara.common.core.utils.MessageUtils;
import org.dromara.common.core.utils.ValidatorUtils;
import org.dromara.common.json.utils.JsonUtils;
import org.dromara.common.satoken.utils.LoginHelper;
import org.dromara.system.domain.vo.SysClientVo;
import org.dromara.system.service.ISysClientService;
import org.dromara.web.domain.vo.LoginVo;
import org.dromara.web.service.IAuthStrategy;
import org.dromara.web.service.SysLoginService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthControllerTest {

    @InjectMocks
    private AuthController authController;

    @Mock
    private ISysClientService clientService;

    @Mock
    private SysLoginService loginService;

    @Mock
    private ScheduledExecutorService scheduledExecutorService;

    // 静态方法的 Mock 句柄
    private MockedStatic<JsonUtils> mockedJsonUtils;
    private MockedStatic<ValidatorUtils> mockedValidatorUtils;
    private MockedStatic<MessageUtils> mockedMessageUtils;
    private MockedStatic<IAuthStrategy> mockedIAuthStrategy;
    private MockedStatic<LoginHelper> mockedLoginHelper;

    @BeforeEach
    void setUp() {

        // 1. 先 Mock 掉 SpringUtil，阻止它报错
        MockedStatic<SpringUtil> mockedSpringUtil = mockStatic(SpringUtil.class);
        // 假设 JsonUtils 依赖了 ObjectMapper 或某些 Bean，可以根据情况返回 Mock 对象
        mockedSpringUtil.when(() -> SpringUtil.getBean(any(Class.class))).thenReturn(null);

        // 2. 再 Mock JsonUtils（此时静态块初始化不会崩溃了）
        mockedJsonUtils = mockStatic(JsonUtils.class);
        mockedValidatorUtils = mockStatic(ValidatorUtils.class);
        mockedMessageUtils = mockStatic(MessageUtils.class);
        mockedIAuthStrategy = mockStatic(IAuthStrategy.class);
        mockedLoginHelper = mockStatic(LoginHelper.class);

        // 注意：用完后记得关闭 mockedSpringUtil
        mockedSpringUtil.close();
    }

    @AfterEach
    void tearDown() {
        // 释放静态 Mock 资源
        mockedJsonUtils.close();
        mockedValidatorUtils.close();
        mockedMessageUtils.close();
        mockedIAuthStrategy.close();
        mockedLoginHelper.close();
    }

    @Test
    @DisplayName("登录失败 - 客户端不存在或认证类型不匹配")
    void login_ShouldReturnFail_WhenClientNotFoundOrGrantTypeInvalid() {
        // 1. Arrange (准备数据)
        String requestBody = "{\"clientId\":\"test_client\",\"grantType\":\"password\"}";
        LoginBody loginBody = new LoginBody();
        loginBody.setClientId("test_client");
        loginBody.setGrantType("password");

        mockedJsonUtils.when(() -> JsonUtils.parseObject(requestBody, LoginBody.class)).thenReturn(loginBody);
        mockedMessageUtils.when(() -> MessageUtils.message("auth.grant.type.error")).thenReturn("认证类型异常");

        // 模拟 client 为 null
        given(clientService.queryByClientId("test_client")).willReturn(null);

        // 2. Act (执行测试)
        R<LoginVo> result = authController.login(requestBody);

        // 3. Assert (完全基于 AssertJ 断言)
        assertThat(result).isNotNull();
        assertThat(result.getCode()).isEqualTo(R.FAIL); // 假定 R.FAIL 为失败状态码
        assertThat(result.getMsg()).isEqualTo("认证类型异常");

        // 验证校验和交互行为
        mockedValidatorUtils.verify(() -> ValidatorUtils.validate(loginBody));
        verify(clientService, times(1)).queryByClientId("test_client");
        verifyNoInteractions(loginService, scheduledExecutorService);
    }

    @Test
    @DisplayName("登录失败 - 客户端状态不正常")
    void login_ShouldReturnFail_WhenClientStatusNotNormal() {
        // 1. Arrange
        String requestBody = "{\"clientId\":\"test_client\",\"grantType\":\"password\"}";
        LoginBody loginBody = new LoginBody();
        loginBody.setClientId("test_client");
        loginBody.setGrantType("password");

        SysClientVo clientVo = new SysClientVo();
        clientVo.setGrantType("password,sms");
        clientVo.setStatus("1"); // 假设 1 代表禁用/非正常状态

        mockedJsonUtils.when(() -> JsonUtils.parseObject(requestBody, LoginBody.class)).thenReturn(loginBody);
        mockedMessageUtils.when(() -> MessageUtils.message("auth.grant.type.blocked")).thenReturn("客户端已被封禁");
        given(clientService.queryByClientId("test_client")).willReturn(clientVo);

        // 2. Act
        R<LoginVo> result = authController.login(requestBody);

        // 3. Assert (AssertJ)
        assertThat(result).isNotNull();
        assertThat(result.getCode()).isEqualTo(R.FAIL);
        assertThat(result.getMsg()).isEqualTo("客户端已被封禁");

        verify(clientService).queryByClientId("test_client");
        verifyNoInteractions(loginService, scheduledExecutorService);
    }

    @Test
    @DisplayName("登录成功 - 验证返回 LoginVo 及异步 SSE 消息触发")
    void login_ShouldReturnOk_WhenCredentialsAreValid() {
        // 1. Arrange
        String requestBody = "{\"clientId\":\"test_client\",\"grantType\":\"password\",\"tenantId\":\"000000\"}";

        LoginBody loginBody = new LoginBody();
        loginBody.setClientId("test_client");
        loginBody.setGrantType("password");
        loginBody.setTenantId("000000");

        SysClientVo clientVo = new SysClientVo();
        clientVo.setGrantType("password");
        clientVo.setStatus(SystemConstants.NORMAL);

        LoginVo expectedLoginVo = new LoginVo();
        expectedLoginVo.setAccessToken("mock_access_token");

        mockedJsonUtils.when(() -> JsonUtils.parseObject(requestBody, LoginBody.class)).thenReturn(loginBody);
        given(clientService.queryByClientId("test_client")).willReturn(clientVo);

        mockedIAuthStrategy.when(() -> IAuthStrategy.login(requestBody, clientVo, "password"))
            .thenReturn(expectedLoginVo);
        mockedLoginHelper.when(LoginHelper::getUserId).thenReturn(1001L);

        // 2. Act
        R<LoginVo> result = authController.login(requestBody);

        // 3. Assert (AssertJ)
        assertThat(result).isNotNull();
        assertThat(result.getCode()).isEqualTo(R.SUCCESS); // 假定 R.SUCCESS 为成功状态码
        assertThat(result.getData()).isNotNull();
        assertThat(result.getData().getAccessToken()).isEqualTo("mock_access_token");

        // 验证依赖调用的交互
        verify(loginService).checkTenant("000000");

        // 验证延时异步任务提交
        verify(scheduledExecutorService).schedule(
            any(Runnable.class),
            eq(5L),
            eq(TimeUnit.SECONDS)
        );
    }
}
