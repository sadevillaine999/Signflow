import SwiftUI

struct AccountSheetView: View {
    @ObservedObject var coordinator: RefreshCoordinator
    @Environment(\.dismiss) private var dismiss

    @State private var email: String = ""
    @State private var password: String = ""
    @State private var twoFactorCode: String = ""
    @State private var pendingStep: AuthStepResponse?
    @State private var pendingTeamsStep: AuthStepResponse?
    @State private var selectedTeamId: String = ""
    @State private var isBusy: Bool = false
    @State private var errorMessage: String?
    @State private var manualExpanded: Bool = false

    @State private var manualEmail: String = ""
    @State private var manualToken: String = ""
    @State private var manualAdsid: String = ""
    @State private var manualTeamId: String = ""

    var body: some View {
        ZStack {
            SignflowPalette.lightBg.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    sheetHeader

                    if coordinator.hasVaultSession {
                        signedInCard
                    }

                    if let teamsStep = pendingTeamsStep {
                        teamPickerCard(step: teamsStep)
                    } else if let step = pendingStep {
                        twoFactorCard(step: step)
                    } else {
                        credentialsCard
                    }

                    manualImportCard
                }
                .padding(.horizontal, 18)
                .padding(.top, 16)
                .padding(.bottom, 28)
            }
        }
        .preferredColorScheme(.light)
        .onAppear {
            if email.isEmpty, let existing = coordinator.accountEmail {
                email = existing
            }
        }
        .onDisappear {
            cancelPendingAuth()
        }
    }

    private var sheetHeader: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Вход в Apple ID")
                    .font(.system(size: 24, weight: .semibold))
                    .foregroundColor(SignflowPalette.lightHeading)
                Text("Локальное шифрование и хранение сессии на устройстве")
                    .font(.system(size: 13))
                    .foregroundColor(SignflowPalette.lightMuted)
            }
            Spacer()
            Button("Закрыть") {
                cancelPendingAuth()
                dismiss()
            }
            .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 34))
        }
    }

    private var signedInCard: some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("Активный аккаунт")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(SignflowPalette.lightHeading)

                if let meta = coordinator.persistedState.account {
                    Text(meta.email)
                        .font(.system(size: 15, weight: .medium))
                        .foregroundColor(SignflowPalette.lightText)
                    if !meta.teamId.isEmpty {
                        Text("Команда: \(meta.teamName.isEmpty ? meta.teamId : "\(meta.teamName) (\(meta.teamId))")")
                            .font(.system(size: 13))
                            .foregroundColor(SignflowPalette.lightMuted)
                    }
                } else {
                    Text("Сессия сохранена в защищённом хранилище Keychain.")
                        .font(.system(size: 13))
                        .foregroundColor(SignflowPalette.lightMuted)
                }

                HStack(spacing: 10) {
                    Spacer()
                    Button("Выйти из аккаунта") {
                        coordinator.signOutAccount()
                        errorMessage = nil
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 36))
                }
            }
        }
    }

    private var credentialsCard: some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 12) {
                Text("Электронная почта")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(SignflowPalette.lightMuted)
                TextField("name@icloud.com", text: $email)
                    .textContentType(.username)
                    .keyboardType(.emailAddress)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .signflowLightField()

                Text("Пароль Apple ID")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(SignflowPalette.lightMuted)
                SecureField("Введите пароль", text: $password)
                    .textContentType(.password)
                    .signflowLightField()

                Text("Пароль не сохраняется на диск — в Keychain зашифрован только токен обновления.")
                    .font(.system(size: 12))
                    .foregroundColor(SignflowPalette.lightMuted)

                if let errorMessage, !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.system(size: 13))
                        .foregroundColor(Color(rgb: 0xB84A39))
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 10) {
                    Spacer()
                    Button("Отмена") {
                        dismiss()
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 38))
                    .disabled(isBusy)

                    Button {
                        Task { await startLogin() }
                    } label: {
                        HStack(spacing: 8) {
                            if isBusy {
                                ProgressView()
                                    .tint(.white)
                            }
                            Text(isBusy ? "Вход..." : "Войти")
                        }
                    }
                    .buttonStyle(FlowButtonStyle(tone: .ink, roundness: 10, minHeight: 38))
                    .disabled(isBusy || email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty)
                }
                .padding(.top, 4)
            }
        }
    }

    private func twoFactorCard(step: AuthStepResponse) -> some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 12) {
                Text("Двухфакторная аутентификация")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(SignflowPalette.lightHeading)

                Text(step.sms == true ? "Введите код подтверждения из SMS." : "Введите 6-значный код с доверенного устройства Apple.")
                    .font(.system(size: 13))
                    .foregroundColor(SignflowPalette.lightMuted)

                if step.retry == true {
                    Text("Неверный код подтверждения. Попробуйте ещё раз.")
                        .font(.system(size: 13))
                        .foregroundColor(Color(rgb: 0xB84A39))
                }

                TextField("000000", text: $twoFactorCode)
                    .keyboardType(.numberPad)
                    .textContentType(.oneTimeCode)
                    .font(.system(size: 20, weight: .semibold, design: .monospaced))
                    .signflowLightField()

                if !step.numbers.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Отправить SMS на номер:")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(SignflowPalette.lightMuted)
                        ForEach(step.numbers) { num in
                            Button("SMS на \(num.number)") {
                                Task { await sendSms(numberId: num.id) }
                            }
                            .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 34))
                            .disabled(isBusy)
                        }
                    }
                }

                HStack(spacing: 8) {
                    Button("На устройства") {
                        Task { await sendAction("send_to_devices") }
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 34))
                    .disabled(isBusy)

                    Button("Повторно") {
                        Task { await sendAction("resend_code") }
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 34))
                    .disabled(isBusy)
                }

                if let errorMessage, !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.system(size: 13))
                        .foregroundColor(Color(rgb: 0xB84A39))
                }

                HStack(spacing: 10) {
                    Spacer()
                    Button("Отмена") {
                        cancelPendingAuth()
                        pendingStep = nil
                        twoFactorCode = ""
                    }
                    .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 38))
                    .disabled(isBusy)

                    Button {
                        Task { await submitCode() }
                    } label: {
                        HStack(spacing: 8) {
                            if isBusy {
                                ProgressView().tint(.white)
                            }
                            Text(isBusy ? "Проверка..." : "Подтвердить")
                        }
                    }
                    .buttonStyle(FlowButtonStyle(tone: .ink, roundness: 10, minHeight: 38))
                    .disabled(isBusy || twoFactorCode.filter(\.isNumber).count != 6)
                }
            }
        }
    }

    private func teamPickerCard(step: AuthStepResponse) -> some View {
        SignflowLightCard {
            VStack(alignment: .leading, spacing: 12) {
                Text("Команда разработчика")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(SignflowPalette.lightHeading)
                Text("Выберите команду для подписи IPA:")
                    .font(.system(size: 13))
                    .foregroundColor(SignflowPalette.lightMuted)

                ForEach(step.teams) { team in
                    let isSelected = selectedTeamId == team.id
                    Button {
                        selectedTeamId = team.id
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(team.name)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundColor(SignflowPalette.lightHeading)
                                Text(team.id)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundColor(SignflowPalette.lightMuted)
                            }
                            Spacer()
                            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                .foregroundColor(isSelected ? Color(rgb: 0x213C58) : SignflowPalette.lightMuted)
                        }
                        .padding(10)
                        .background(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .fill(isSelected ? Color(rgb: 0xEDF2F7) : Color.white)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .stroke(isSelected ? SignflowPalette.lightFocus : SignflowPalette.lightFieldBorder, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }

                if let errorMessage, !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.system(size: 13))
                        .foregroundColor(Color(rgb: 0xB84A39))
                }

                HStack {
                    Spacer()
                    Button("Продолжить") {
                        let chosen = step.teams.first(where: { $0.id == selectedTeamId }) ?? step.teams.first
                        Task { await finalizeLogin(step: step, chosenTeam: chosen) }
                    }
                    .buttonStyle(FlowButtonStyle(tone: .ink, roundness: 10, minHeight: 38))
                    .disabled(isBusy)
                }
            }
        }
    }

    private var manualImportCard: some View {
        SignflowLightCard {
            DisclosureGroup("Импорт токена сессии вручную", isExpanded: $manualExpanded) {
                VStack(alignment: .leading, spacing: 10) {
                    TextField("Apple ID", text: $manualEmail)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .signflowLightField()
                    TextField("Токен сессии", text: $manualToken)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .signflowLightField()
                    TextField("ADSID", text: $manualAdsid)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .signflowLightField()
                    TextField("Team ID (опционально)", text: $manualTeamId)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .signflowLightField()

                    HStack {
                        Spacer()
                        Button("Сохранить в Keychain") {
                            Task { await saveManual() }
                        }
                        .buttonStyle(FlowButtonStyle(tone: .outline, roundness: 10, minHeight: 36))
                        .disabled(isBusy || manualEmail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || manualToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
                .padding(.top, 10)
            }
            .foregroundColor(SignflowPalette.lightHeading)
        }
    }

    private func startLogin() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            let step = try await CoreBridge.authStart(
                email: email,
                password: password,
                storageDir: KeychainStore.isideloadStorageURL.path,
                anisetteUrl: coordinator.anisetteUrl
            )
            await handleStepResponse(step)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func submitCode() async {
        guard let handle = pendingStep?.handle else { return }
        let digits = String(twoFactorCode.filter(\.isNumber).prefix(6))
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            let step = try await CoreBridge.authRespond(handle: handle, action: "submit_code", code: digits)
            await handleStepResponse(step)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func sendSms(numberId: UInt32) async {
        guard let handle = pendingStep?.handle else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            let step = try await CoreBridge.authRespond(handle: handle, action: "send_sms", numberId: numberId)
            await handleStepResponse(step)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func sendAction(_ action: String) async {
        guard let handle = pendingStep?.handle else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            let step = try await CoreBridge.authRespond(handle: handle, action: action)
            await handleStepResponse(step)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func handleStepResponse(_ step: AuthStepResponse) async {
        if step.state == "needs_2fa" {
            pendingStep = step
            twoFactorCode = ""
            return
        }
        pendingStep = nil
        if step.teams.count > 1 {
            selectedTeamId = step.teams[0].id
            pendingTeamsStep = step
            return
        }
        await finalizeLogin(step: step, chosenTeam: step.teams.first)
    }

    private func finalizeLogin(step: AuthStepResponse, chosenTeam: AuthTeamInfo?) async {
        guard let token = step.token, !token.isEmpty,
              let adsid = step.adsid, !adsid.isEmpty else {
            errorMessage = "Apple вернула неполные данные сессии."
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let resolvedEmail = step.email ?? email.trimmingCharacters(in: .whitespacesAndNewlines)
            let now = UInt64(Date().timeIntervalSince1970)
            try await coordinator.saveAuthenticatedAccount(
                email: resolvedEmail,
                token: token,
                duration: step.duration ?? 28_800,
                expiry: step.expiry ?? (now + 28_800),
                adsid: adsid,
                team: chosenTeam
            )
            password = ""
            twoFactorCode = ""
            pendingTeamsStep = nil
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func saveManual() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        let cleanEmail = manualEmail.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanToken = manualToken.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanAdsid = manualAdsid.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTeam = manualTeamId.trimmingCharacters(in: .whitespacesAndNewlines)
        let now = UInt64(Date().timeIntervalSince1970)
        let session = StoredSessionInput(
            email: cleanEmail,
            token: cleanToken,
            duration: 28_800,
            expiry: now + 28_800,
            adsid: cleanAdsid.isEmpty ? cleanEmail : cleanAdsid,
            teamId: cleanTeam.isEmpty ? nil : cleanTeam,
            anisetteUrl: coordinator.anisetteUrl.isEmpty ? nil : coordinator.anisetteUrl
        )
        do {
            try await coordinator.saveManualSession(session)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func cancelPendingAuth() {
        guard let handle = pendingStep?.handle else { return }
        pendingStep = nil
        Task {
            await CoreBridge.authCancel(handle: handle)
        }
    }
}
