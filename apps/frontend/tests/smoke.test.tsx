import { render, screen } from "@testing-library/react";
import React from "react";
import { describe, expect, it } from "vitest";
import { LoginForm } from "@/components/login-form";

describe("LoginForm", () => {
  it("renders demo login form", () => {
    render(<LoginForm onSuccess={() => undefined} />);
    expect(screen.getByText("Ingreso seguro")).toBeTruthy();
  });
});
