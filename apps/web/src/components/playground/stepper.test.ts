import { describe, expect, it } from "vitest";
import { createStepperReducer, initialStepper, type StepperAction, type StepperState } from "./stepper";

const reduce = createStepperReducer(9);
const run = (actions: StepperAction[], from: StepperState = initialStepper()) => actions.reduce(reduce, from);

describe("stepper reducer", () => {
  it("starts at step 0, paused, 1x", () => {
    expect(initialStepper()).toEqual({ index: 0, playing: false, speed: 1 });
  });

  it("moves with next and prev and clamps at both ends", () => {
    expect(run([{ type: "next" }, { type: "next" }]).index).toBe(2);
    expect(run([{ type: "prev" }]).index).toBe(0);
    expect(run(Array.from({ length: 20 }, () => ({ type: "next" }) as const)).index).toBe(8);
  });

  it("goto clamps and stops playback on the last step", () => {
    expect(run([{ type: "goto", index: 99 }]).index).toBe(8);
    expect(run([{ type: "play" }, { type: "goto", index: 8 }]).playing).toBe(false);
    expect(run([{ type: "goto", index: -4 }]).index).toBe(0);
  });

  it("advance only moves while playing and stops itself at the end", () => {
    expect(run([{ type: "advance" }]).index).toBe(0);
    const playing = run([{ type: "play" }, { type: "goto", index: 7 }]);
    expect(playing.playing).toBe(true);
    const end = reduce(playing, { type: "advance" });
    expect(end).toMatchObject({ index: 8, playing: false });
  });

  it("play on the finished walkthrough restarts it", () => {
    expect(run([{ type: "goto", index: 8 }, { type: "play" }])).toMatchObject({ index: 0, playing: true });
  });

  it("toggle flips playing; restart returns to the start paused", () => {
    expect(run([{ type: "toggle" }]).playing).toBe(true);
    expect(run([{ type: "toggle" }, { type: "toggle" }]).playing).toBe(false);
    expect(run([{ type: "play" }, { type: "next" }, { type: "restart" }])).toMatchObject({ index: 0, playing: false });
  });

  it("keeps speed within 0.5x to 2x", () => {
    expect(run([{ type: "speed", speed: 10 }]).speed).toBe(2);
    expect(run([{ type: "speed", speed: 0.1 }]).speed).toBe(0.5);
    expect(run([{ type: "speed", speed: 1.5 }]).speed).toBe(1.5);
  });
});
