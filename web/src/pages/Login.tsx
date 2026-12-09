import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Button, Card, Field, Input } from "@/components/ui";
import { post, queryClient } from "@/lib/api";

export function LoginPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const login = useMutation({
    mutationFn: () => post("/auth/login", { username, password }),
    onSuccess: async () => {
      await queryClient.invalidateQueries();
      navigate(params.get("next") || "/");
    },
  });
  return (
    <div className="min-h-full flex items-center justify-center p-6">
      <Card className="w-full max-w-sm p-7">
        <div className="flex items-center gap-3 mb-6">
          <img src="/favicon.svg" className="size-10" alt="" />
          <div>
            <h1 className="text-lg font-semibold">Sign in to otgen</h1>
            <p className="text-xs text-muted">OT Traffic Generator</p>
          </div>
        </div>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); login.mutate(); }}>
          <Field label="Username"><Input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus autoComplete="username" /></Field>
          <Field label="Password"><Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /></Field>
          {login.error && <p className="text-sm text-red-600">{(login.error as Error).message}</p>}
          <Button type="submit" variant="primary" className="w-full" loading={login.isPending}>Sign in</Button>
        </form>
      </Card>
    </div>
  );
}
