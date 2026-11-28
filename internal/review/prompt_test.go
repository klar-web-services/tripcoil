package review

// Prompt is every question's prompt in a row: what the tests of the wording look into.
var Prompt = StepPrompt(StepReach, "x") + StepPrompt(StepJudge, "x") + StepPrompt(StepCard, "x") + StepPrompt(StepSummary, "x")
